# arch — Specification

> Status: **v1.0** (Stage 2 design lock). v0.2 split DomainPrimitive
> into a backend-aware trait; v1.0 locks the MSR/system-register
> access policy, the crate layout, the canonical idle primitive
> (`idle_halt_then_disable`), the per-arch MMIO discipline, and
> the SDK ABI versioning policy.

## 1. Purpose & scope

**Owns:** The Rust trait surface that abstracts CPU, MMU, interrupt
controller, timer, and cache operations. Per-arch crates (`arch-x86_64`,
`arch-aarch64`) implement the traits.

**Does NOT own:** Policy (who gets which domain, which IRQ goes where).
That lives in `frame/`, `memory/`, `interrupts/`.

## 2. Assumptions

- Boot environment hands control to the kernel with MMU either off or in
  a known identity-mapped state (see `boot/`).
- Exactly one arch backend is linked at build time; `#[cfg(target_arch)]`
  selects it.

## 3. Public interface

On x86, `rdt::l3_allocation()` returns the unified L3 CAT mask width,
shareable bits, sparse-mask capability, register scope and usable class count.
The class count respects other resources selected by the same PQR_ASSOC.
`allocation_mask` and `program_allocation_mask` use recoverable MSR accesses
and verify programmed masks. `set_allocation_class` preserves the RMID and
checks hardware readback. Local register probes preserve an interrupted
probe's pending recovery address and fault result; `msr::rdmsr_or_gp_nested`
and `msr::wrmsr_or_gp_nested` are the recoverable MSR accesses with that
guarantee, for interrupt-context callers such as a cross-CPU call's target.
`msr::rdmsr_safe_on_cpu` / `msr::wrmsr_safe_on_cpu` (Linux `rdmsrq_safe_on_cpu`)
run them on another CPU through `narf_lib::smp_call::call_on_cpu`.

`x86_64::mce_core` is Linux's machine-check core (`mce/core.c`): the
`mca_config` tunables (`check_interval` 300 s, `monarch_timeout` -1 until
`init` picks 1 s on Intel Core+ and 0 elsewhere, `dont_log_ce`, `print_all`,
`ignore_ce`, `cmci_disabled`), per-CPU bank control (`num_banks`, `bank_ctl` →
`BankError::{Invalid, NoDevice}`, `set_bank_ctl` + `restart`) and polling.
`poll_cpu(cpu)` runs `machine_check_poll` on that CPU through `call_on_cpu`
(SMCA, SER/UCNA and `MCA_DESTAT` rules, `dont_log_ce`), hands each `McRecord`
to the decoders (`register_decoder`, then the `set_default_notifier` sink)
and returns the next interval (halved to 10 ms after an error, doubled up to
`check_interval`; 0 = off). Records logged before `late_init` are queued.
`init` sets banks up Linux's way (`MCi_CTL` all-ones, read back) and each
CPU then sets `CR4.MCE` (`mcheck_cpu_init`). NARF routes no CMCI or AMD
threshold vector, so corrected errors are found by polling.
`fake_enable(count, cpu)` / `fake_disable` install a lock-free fake bank set
(banks and `MCG_STATUS`) for smokes.

`x86_64::mce_exc::do_machine_check(&McRegs { ip, cs })` is Linux's
`do_machine_check` for the CPU it runs on, called by frame/'s vector-18
entry: no lock, allocation or console output. It grades every valid bank
with `x86_64::mce_severity::mce_severity` (Linux's `severities[]` without
`CONFIG_MEMORY_FAILURE`, and the AMD rules), logs graded errors into a
32-slot lock-free record pool, clears the banks it took and `MCG_STATUS`,
and returns `McAction::{Return, Unexpected, Panic(McPanic)}`. Panic covers
every `MCE_PANIC_SEVERITY` error, an error that needs the interrupted user
task killed (no task work from the IST stack) and a kernel IP without
`RIPV`; on panic the banks stay latched. `mce_exc::drain()` (task context)
hands the pool to the decoder chain; `write_mce` / `write_panic` print
`__print_mce` / `mce_panic`'s report. No monarch rendezvous.

`idle_halt_then_disable` requires and returns with IRQs masked. x86 uses
`sti; hlt; cli`; aarch64 completes preceding stores with DSB and executes WFI
while keeping DAIF.I set. A pending physical IRQ wakes WFI even when delivery
is masked, preserving the caller's final wake check until it restores IRQs.

`x86_64::topology::discover()` selects a valid extended topology leaf in
the order 0x1F, 0x80000026, 0x0B. It decodes the AMD CCD and socket
levels into the tile and die domains used by x86 topology consumers.

`x86_64::cache_topology::current_llc() -> Option<LastLevelCache>` returns the
size in bytes (`bytes`) and an opaque CPUID-derived identity (`id`) of this CPU's
last data cache, for cold per-CPU topology discovery. `current_llc_id()` is the
identity alone. Every CPU with deterministic cache leaves has one; for the L3 of
an AMD CPU before Zen the node ID stands in. It uses extended APIC IDs and cache-sharing geometry (including early Zen's
CCX rule). Unsupported or untrustworthy topology returns `None`; callers must
not substitute a NUMA node and report it as an LLC.
The BSP and each AP publish a snapshot on the owning CPU during startup.
`cpu_caches(cpu) -> &'static [CpuCache]` returns its deterministic CPUID
cache leaves in hardware order, or an empty slice when unavailable.
Each leaf exposes its geometry and Linux cache ID. `CpuCache::shares_with`
compares physical sharing across CPUs, including AMD cache-complex boundaries.
`cpu_cluster_id(cpu)` returns the Linux x86 L2 topology ID when available.
`current_core_id() -> Option<u32>` returns the executing CPU's physical-core
identity: its extended APIC ID with the SMT bits shifted out (the SMT level
of leaf 0x1F / 0x80000026 / 0x0B, found by scanning the subleaves as Linux
`parse_topology_leaf` does, or `ThreadsPerCore` of leaf 0x8000001E on
AMD/Hygon family 17h and later without one, `parse_8000_001e`, or leaf 1's
logical-processor count against leaf 4's core count on Intel/Centaur/Zhaoxin
without either, `parse_legacy`). Two CPUs are SMT siblings exactly when
their identities are equal (`match_smt`: same package, die and core).
`None` when no usable identity source exists (no extended leaf and no
fallback for the vendor); the scheduler then treats the CPU as the only
thread of its core. When a source exists but describes no SMT level, the
identity is the full APIC ID, which likewise makes each thread its own core.
`cpu_core_id(cpu)` returns the identity `cpu` published.
`cpu_amd_die_node(cpu)` returns the hardware node ID on AMD/Hygon packages
with more than one node.

`access_user_u64_guarded(address, write)` performs one aligned atomic user
qword access: `None` loads with acquire ordering, `Some(value)` stores with
release ordering and returns that value. The unsafe caller validates the
entire user range and owns the active syscall address space. Racing unmaps
and unrecoverable page faults return `Err`; misalignment is rejected before
access. The helper uses the existing per-CPU probe and IRQ restoration
contract, including re-resolving the CPU after a healed x86 page fault.
It never substitutes byte copies or a modifying operation for a load.

Sketched shape:

```rust
pub trait Cpu {
    fn halt() -> !;
    fn current_cpu() -> CpuId;
    unsafe fn enable_interrupts();
    unsafe fn disable_interrupts();
    fn feature_flags() -> FeatureFlags; // PKS, PKU, UIPI, MTE, PAC, ...
}

pub trait Mmu { /* map, unmap, tlb ops; base + huge page sizes */ }
pub trait IntCtrl { /* configure, mask, send_ipi, eoi */ }
pub trait Timer { /* read_counter, set_oneshot_ns */ }

/// Domain-rights primitive. The backends are NOT interchangeable —
/// see §4 and §5. Callers MUST use `DomainPrimitive::BACKEND` to
/// decide whether a single-instruction rights flip is available.
pub trait DomainPrimitive {
    const BACKEND: DomainBackend;     // Pks | Mte
    type SavedState: Copy;

    /// Read the live domain-rights state on this CPU into `out`.
    unsafe fn save() -> Self::SavedState;

    /// The kernel's own rights, with no domain scope open: what
    /// `kernel_switch` leaves on the CPU between two tasks. A process's
    /// address space and EL0's settings are as they are now.
    unsafe fn neutral() -> Self::SavedState;

    /// Restore `s` to the live domain-rights state on this CPU.
    /// Must serialise with respect to subsequent loads / stores.
    unsafe fn restore(s: Self::SavedState);

    /// Rights-flip helper. On PKS this is a single `WRMSR IA32_PKRS`.
    /// On MTE there is no equivalent — the function reconfigures
    /// `SCTLR_EL1.TCF` and relies on pointer-tag discipline for the
    /// actual access check. Callers must not treat the two as
    /// performance-equivalent.
    unsafe fn set_rights(domain: u8, rights: Self::Rights);

    /// FRAME-open scope: `frame` + FRAME_TCB + `target` reachable,
    /// plus — on PKS — the protection key of the kernel stack the
    /// caller is running on. Scope entry is routinely reached from
    /// a third domain's stack (a USERSPACE_K syscall stack entering
    /// KEYS, a driver task entering a module/BPF scope); a scope
    /// that denied its own stack would fault on its first push.
    /// This is the same stack-key invariant trap entry (union of
    /// interrupted rights), syscall entry (stack-domain admission)
    /// and `kernel_switch` (return PC stashed before neutralising)
    /// maintain: live rights always allow the current stack's key.
    unsafe fn enter_domain(frame: u8, target: u8) -> Self::SavedState;
    unsafe fn exit_domain(saved: Self::SavedState);

    /// FRAME-closed scope (#4011 S5): `target` read-write, the
    /// FRAME_TCB key (15) read-only so the CPU can read the
    /// IDT/GDT/TSS to deliver a trap, FRAME denied. `None` when
    /// the backend cannot express closure (PCID, MTE).
    unsafe fn enter_domain_only(target: u8) -> Option<Self::SavedState>;

    /// IRQ-handler scope: FRAME + FRAME_TCB + `target` reachable,
    /// every other domain denied. `None` when the backend has no
    /// per-handler rights state (PCID, MTE); the handler then
    /// runs with trap-entry rights.
    unsafe fn enter_irq_scope(target: u8) -> Option<Self::SavedState>;
}

pub enum DomainBackend { Pks, Mte }

/// `routing`: what this CPU allocates from. One word per CPU holds the
/// reported domain and the number of open shared-allocation windows.
pub struct AllocRouting(/* u16 */);        // Copy, Eq; NEUTRAL = FRAME, no window
impl AllocRouting {
    pub const fn new(domain: u8, windows: u8) -> Self;
    pub const fn domain(self) -> u8;
    pub const fn windows(self) -> u8;
    pub const fn allocation_domain(self) -> u8; // FRAME inside a window
}
pub fn current_routing() -> AllocRouting;
pub fn replace_routing(next: AllocRouting) -> AllocRouting;
pub fn set_routing(saved: AllocRouting);   // on a switch to another task
pub fn current_domain_byte() -> u8;        // the reported domain, windows or not
pub fn enter_domain_scope(domain: u8) -> AllocRouting; // sets the windows aside
pub fn exit_domain_scope(previous: AllocRouting);
pub fn replace_shared_alloc_windows(windows: u8) -> u8;
/// Which loadable module's code runs here; carried with the routing word.
pub struct ModuleContext { pub callback: u64, pub init: u64 } // 0: none
pub fn module_context() -> ModuleContext;
pub fn replace_module_context(next: ModuleContext) -> ModuleContext;
pub fn swap_module_callback(id: u64) -> u64;
pub fn swap_module_init(id: u64) -> u64;
/// FRAME, no window and no module until it drops: interrupts, faults,
/// foreign work.
pub struct NeutralRouting;
impl NeutralRouting { pub fn enter() -> Self; }

/// Architecture-owned trap ABI. `frame` materialises this exact layout in
/// assembly and the executor receives only a typed reference when deciding
/// whether to preempt. Neither crate keeps a mirror definition.
#[cfg(target_arch = "x86_64")]
pub struct x86_64::trap_frame::TrapFrame { /* domain prefix, GPRs, return frame */ }
#[cfg(target_arch = "aarch64")]
pub struct aarch64::trap_frame::TrapFrame { /* MTE prefix, GPRs, SP_EL0, ELR/SPSR, FP/SIMD image */ }

/// Architecture-owned continuation state used only by the executor core.
/// Domain state is an opaque tail saved/restored by `kernel_switch`, before
/// any outgoing-context store and after the last incoming-context load.
/// Policy crates never receive this type or the switch entry point.
#[cfg(target_arch = "x86_64")]
pub struct x86_64::kernel_ctx::KernelContext {
    /* callee-saved GPRs, RSP, RIP, RFLAGS, opaque PKRS-or-CR3 state */
}
#[cfg(target_arch = "aarch64")]
pub struct aarch64::kernel_ctx::KernelContext {
    /* x19-x29, SP, PC, DAIF, opaque SCTLR/GCR/TCO state, d8-d15 */
}
#[cfg(target_arch = "x86_64")]
pub unsafe extern "C" fn x86_64::kernel_ctx::kernel_switch(
    out: *mut x86_64::kernel_ctx::KernelContext,
    incoming: *const x86_64::kernel_ctx::KernelContext,
);
#[cfg(target_arch = "aarch64")]
pub unsafe extern "C" fn aarch64::kernel_ctx::kernel_switch(
    out: *mut aarch64::kernel_ctx::KernelContext,
    incoming: *const aarch64::kernel_ctx::KernelContext,
);
/// A fresh context names its stack's protection key: on x86_64 the
/// seeded rights are FRAME+TCB+stack-domain (neutral FRAME+TCB
/// alone denies a domain-keyed stack and faults on the trampoline's
/// first push); `None` is an ordinary FRAME stack. `kernel_switch`
/// saves/restores the concrete PKRS verbatim, neutral included.
/// aarch64 accepts the argument for parity; domain stacks refuse
/// there, so fresh stacks are untagged.
pub fn KernelContext::fresh(
    stack_top: u64, entry: u64, arg: u64, stack_domain: Option<u8>,
) -> Self;

/// True only while the executing CPU owns a guarded kernel-user copy probe.
/// Trap handlers use this to forbid reclaim parking until fixup/disarm.
#[cfg(target_arch = "x86_64")]
pub fn x86_64::smap::guarded_copy_armed() -> bool;
#[cfg(target_arch = "aarch64")]
pub fn aarch64::uaccess::guarded_copy_armed() -> bool;

/// AArch64 EL0 FP/SIMD image: Q0-Q31 followed by FPCR and FPSR.
#[cfg(target_arch = "aarch64")]
pub struct aarch64::UserFpState { /* 528 bytes, 16-byte aligned */ }
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::save_user_fp_state(state: *mut u8);
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::restore_user_fp_state(state: *const u8);
/// x86 CPUID snapshot. `arat` (always-running APIC timer) is CPUID.06H:EAX[2]
/// OR'd with Linux's vendor rule (`init_amd`: AMD family 12h+; `init_hygon`:
/// every Hygon part); `interrupts::timer_pump` drops the HPET broadcast on it.
#[cfg(target_arch = "x86_64")]
pub struct x86_64::Features { pub tsc_deadline: bool, pub arat: bool, /* ... */ }
#[cfg(target_arch = "x86_64")]
pub const fn x86_64::cpuid::arat_implied_by_vendor(vendor: [u32; 3], signature: u32) -> bool;
/// GIC CPU-interface intrinsics used by `interrupts::aarch64`. GICv3:
/// `ICC_*_EL1` system registers (valid only when
/// `Features::gicv3_sysreg`). GICv2: memory-mapped `GICC`, through the
/// fenced MMIO accessors. All of them are bracketed by
/// `compiler_fence(SeqCst)` (§4).
#[cfg(target_arch = "aarch64")]
pub struct aarch64::Features { pub gicv3_sysreg: bool, /* ... */ }
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::sysreg::{read_icc_iar1_el1, write_icc_eoir1_el1,
    write_icc_sre_el1, write_icc_pmr_el1, write_icc_igrpen1_el1,
    write_icc_sgi1r_el1};
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::mmio::{read_u32, write_u32, read_u8, write_u8};
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::sysreg::read_ttbr0_el1() -> u64;
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::sysreg::write_ttbr0_el1(value: u64);
/// Whether this CPU sets access flags itself (`TCR_EL1.HA`, `cpu_has_hw_af`).
#[cfg(target_arch = "aarch64")]
pub fn aarch64::sysreg::hw_access_flag() -> bool;
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::sysreg::read_ttbr1_el1() -> u64;
#[cfg(target_arch = "aarch64")]
pub const aarch64::sysreg::TTBR_EL1_CNP: u64; // bit 0 of TTBRn_EL1
#[cfg(target_arch = "aarch64")]
pub fn aarch64::sysreg::id_aa64mmfr2_el1() -> u64;

/// Full-register SMCCC conduit (DEN0028E §2.6) for SiP firmware services
/// that use more than `x0..x3` (Qualcomm SCM: `x1` arginfo, `x2..x5`
/// values, `x6` session word returned on a retried call). `regs` carries
/// `x0..x7` in and out; `x8..x17` are clobbered; the asm is not `nomem`
/// and is bracketed by `compiler_fence(SeqCst)` (§4). `psci::smc`/`hvc`
/// remain the 4-register PSCI helpers.
#[cfg(target_arch = "aarch64")]
pub mod aarch64::smccc {
    pub const FAST_CALL: u32;   // x0 bit 31
    pub const SMC64: u32;       // x0 bit 30
    pub const OWNER_SHIFT: u32; // 24
    pub const OWNER_CPU: u32;
    pub const OWNER_SIP: u32;
    pub const OWNER_STANDARD: u32;
    pub const fn call_val(fast: bool, smc64: bool, owner: u32, function: u32) -> u32;
    pub unsafe fn smc_call(regs: &mut [u64; 8]);
    pub unsafe fn hvc_call(regs: &mut [u64; 8]);
}

/// PSCI is owned by `aarch64::psci` and nothing else issues an
/// `smc #0` / `hvc #0` for it. The boot path selects the conduit
/// from the DT `/psci` `method` property (`"hvc"` / `"smc"`,
/// `conduit_from_method`); the default is HVC (QEMU virt) until
/// then. `init()` negotiates PSCI_VERSION + PSCI_FEATURES over the
/// selected conduit and records the outcome (`cpu_suspend_supported`,
/// `cpu_on_supported`, `cpu_off_supported`), and the CPU that a
/// trusted OS is resident on (`tos_resident_on`, Linux
/// `psci_init_migrate`), which refuses CPU_OFF; CPU_ON, CPU_SUSPEND
/// (incl. the standby idle entry `cpu_suspend_standby`), CPU_OFF,
/// AFFINITY_INFO, SYSTEM_OFF, SYSTEM_RESET and SYSTEM_RESET2
/// (`system_reset2(reset_type, cookie)`, offered when `system_reset2_supported()`: PSCI 1.0+ and
/// PSCI_FEATURES) all dispatch on the selected conduit. Kernel tests
/// drive both conduits through a fake trap (`set_fake_trap`,
/// `kernel-test` only) so selection is covered off-silicon.
#[cfg(target_arch = "aarch64")]
pub mod aarch64::psci {
    pub enum Conduit { Hvc, Smc }
    pub fn set_conduit(c: Conduit);
    pub fn conduit() -> Conduit;
    pub fn conduit_from_method(method: &str) -> Option<Conduit>;
    pub fn init() -> InitReport;
    pub fn cpu_on(target_aff: u64, entry: u64, context: u64) -> i32;
    pub fn cpu_off() -> i32;                               // returns on failure alone
    pub fn affinity_info(target_aff: u64, lowest_level: u64) -> i32; // AFFINITY_LEVEL_*
    pub fn cpu_off_supported() -> bool;                    // PSCI 0.2 or later
    pub fn tos_resident_on(mpidr: u64) -> bool;
    pub fn cpu_suspend(power_state: u32, entry: u64, context: u64) -> i32;
    pub fn cpu_suspend_standby() -> i32;
    pub fn cpu_suspend_supported() -> bool;
    pub fn cpu_on_supported() -> bool;
    // CPU_SUSPEND's PSCI_FEATURES flags (any non-negative answer means
    // implemented): the original or extended power_state format.
    pub fn has_ext_power_state() -> bool;
    pub fn power_state_is_valid(state: u32) -> bool;
    pub fn power_state_loses_context(state: u32) -> bool;
    // SMCCC discovery (psci_init_smccc): SMCCC_VERSION only after
    // PSCI_FEATURES lists it; ARCH_FEATURES only at SMCCC >= 1.1.
    pub fn smccc_version() -> u32;
    pub fn smccc_arch_features(fid: u32) -> i32;
}

/// Per-CPU identification (`cpuinfo_arm64`): MIDR, ID_AA64PFR0/PFR1/MMFR1,
/// CLIDR and the firmware's SMCCC_ARCH_FEATURES answers for
/// ARCH_WORKAROUND_1/2/3, read by `record_current` on the CPU they
/// describe (a pinned task) and published under its logical id.
#[cfg(target_arch = "aarch64")]
pub mod aarch64::cpu_facts {
    pub struct CpuFacts { pub midr: u32, pub pfr0: u64, pub pfr1: u64,
        pub mmfr1: u64, pub clidr: u64, pub fw_wa1: i32, pub fw_wa2: i32,
        pub fw_wa3: i32 }
    pub fn record_current() -> CpuFacts;
    pub fn facts(cpu: usize) -> Option<CpuFacts>;
}

/// CPUs on which `TLBI ..IS; DSB ISH` does not wait for the accesses that use the
/// old translation (Linux v7.4 `arm64_repeat_tlbi_list`). Every broadcast `TLBI`
/// ends with `tlbi_sync_inner_shareable`, which repeats one once such a CPU is up.
#[cfg(target_arch = "aarch64")]
pub mod aarch64::cpu_errata {
    pub fn needs_repeated_tlbi(midr: u32) -> bool;
    pub unsafe fn tlbi_sync_inner_shareable();   // __tlbi_sync_s1ish_kernel, ISB
}

/// FSGSBASE is enabled independently on every supporting CPU before EL0 runs.
/// The accessors use RDFSBASE/WRFSBASE only when the current CPU's CR4 cache
/// confirms the enable bit and otherwise use the architectural MSR fallback.
#[cfg(target_arch = "x86_64")]
pub fn x86_64::user_mode::fsgsbase_supported() -> bool;
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::user_mode::enable_fsgsbase();
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::user_mode::user_fs_base() -> u64;
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::user_mode::user_fs_base_for_cpu(cpu: usize) -> u64;
// `cpu` must identify the executing CPU; this form reuses a pinned caller's id.
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::user_mode::set_user_fs_base(fs_base: u64);

/// User protection keys are enabled only on CPUs that advertise CPUID.PKU.
/// The PKRU register is task state, distinct from supervisor PKRS domain state.
#[cfg(target_arch = "x86_64")]
pub fn x86_64::pku::supported() -> bool;
#[cfg(target_arch = "x86_64")]
pub fn x86_64::pku::enabled() -> bool;
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::pku::enable_current_cpu() -> bool;
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::pku::read() -> u32;
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::pku::write(value: u32);
/// The PKRU of a new program and of a signal handler: only key 0 is open.
#[cfg(target_arch = "x86_64")]
pub const x86_64::pku::INIT: u32 = 0x5555_5554;
#[cfg(target_arch = "x86_64")]
pub const fn x86_64::pku::allows(pkru: u32, key: u8, write: bool) -> bool;
#[cfg(target_arch = "x86_64")]
pub const fn x86_64::pku::with_rights(pkru: u32, key: u8, rights: u32) -> u32;
/// All keys are open from `open` until `enter_handler`, which leaves `INIT`, or
/// until it is dropped, which restores the interrupted program's value.
#[cfg(target_arch = "x86_64")]
pub struct x86_64::pku::HandlerKeys;

/// Process PCIDs are independent of the PKS/PCID domain backend. Boot calls
/// `enable_pcide` on every CPU, then closes the global gate after SMP discovery.
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::pcid::enable_pcide();
#[cfg(target_arch = "x86_64")]
pub fn x86_64::pcid::finalize_process_pcid(online_cpu_mask: u64);
#[cfg(target_arch = "x86_64")]
pub fn x86_64::pcid::process_pcid_ready() -> bool;
#[cfg(target_arch = "x86_64")]
pub fn x86_64::pcid::process_pcid_cpu_count() -> u64;

/// EL0 entry/resume variants that first abandon the current EL1 frames and
/// reset SP_EL1 to the supplied per-task kernel-stack top.
#[cfg(target_arch = "aarch64")]
pub unsafe extern "C" fn aarch64::enter_user_mode_at_top(
    pc: u64, user_sp: u64, kernel_stack_top: u64,
) -> !;
#[cfg(target_arch = "aarch64")]
pub unsafe extern "C" fn aarch64::enter_user_mode_with_arg_at_top(
    pc: u64, user_sp: u64, arg: u64, kernel_stack_top: u64,
) -> !;
#[cfg(target_arch = "aarch64")]
pub unsafe extern "C" fn aarch64::enter_user_mode_resume_at_top(
    state: *const aarch64::UserState, kernel_stack_top: u64,
) -> !;

/// The one `iretq` that returns to user mode, jumped to with the frame at RSP
/// and the user's GS base live. `frame/` knows its fault by its address.
#[cfg(target_arch = "x86_64")]
pub unsafe extern "C" fn x86_64::user_mode::narf_iretq_to_user() -> !;
/// The si_code of the exception the live FPU registers hold and do not mask:
/// #XM's for `simd`, else #MF's. `None` if there is none.
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::sse::fp_exception(simd: bool) -> Option<i32>;
/// The MXCSR bits this CPU has, read by `xsave::init_task_fpu`.
#[cfg(target_arch = "x86_64")]
pub fn x86_64::xsave::mxcsr_mask() -> u32;

/// What EL0 may use without a trap (SCTLR_EL1, CNTKCTL_EL1, PMUSERENR_EL0),
/// written by each CPU before it runs a user task, and whether it is so.
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::el0_access::init_current_cpu();
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::el0_access::is_current_cpu_initialised() -> bool;

/// Current-CPU speculative-execution policy. Remote changes require an
/// IPI/rendezvous that executes this function on the target CPU.
pub enum speculation::Policy { Disabled, Protected }
pub enum speculation::State {
    Unconfigured, Disabled, Protected, Unsupported, Failed,
}
pub unsafe fn speculation::configure_current_cpu(
    policy: speculation::Policy,
) -> speculation::State;
pub fn speculation::state(cpu: usize) -> speculation::State;
// aarch64: `Protected` clears PSTATE.SSBS and SCTLR_EL1.DSSBS (exception
// entry to EL1 keeps the mitigation), `Disabled` sets both; the state is
// `Protected` only when both read back.

/// Current baseline bits from the last verified policy transition.
/// Unconfigured, transitioning, unsupported or failed CPUs yield None.
#[cfg(target_arch = "x86_64")]
pub struct speculation::X86Controls {
    pub auto_ibrs: bool, pub ibrs: bool, pub stibp: bool,
    pub ssbd: bool,        // SSBD set in the baseline, for every task
    pub ssbd_switch: bool, // SSBD verified switchable; task switch armed
}
#[cfg(target_arch = "x86_64")]
pub fn speculation::x86_controls(cpu: usize) -> Option<speculation::X86Controls>;

/// `mitigations=`: Linux `kernel/cpu.c` (`mitigations_parse_cmdline`,
/// `cpu_mitigations_off`, `cpu_mitigations_auto_nosmt`,
/// `cpu_attack_vector_mitigated`). Both architectures parse and record it;
/// see `cpu-security.md` for what follows it.
pub enum mitigations::CpuMitigations { Off, Auto, AutoNosmt }
pub enum mitigations::AttackVector { UserKernel, UserUser, GuestHost, GuestGuest }
pub enum mitigations::SmtMitigations { Off, Auto, On }
pub const mitigations::ARCH_HAS_ATTACK_VECTORS: bool; // x86_64 only
pub enum mitigations::Unsupported<'a> { Value(&'a str), Option(&'a str) } // Display: Linux's pr_crit text
pub struct mitigations::Mitigations { /* global option, vector mask, SMT */ }
impl mitigations::Mitigations {
    // auto; user_kernel + user_user, on x86_64 guest_host + guest_guest; SMT auto
    pub const DEFAULT: Self;
    /// One `mitigations=<arg>` on top of the earlier ones.
    pub fn apply<'a>(&mut self, arg: &'a str, attack_vectors: bool)
        -> Result<(), mitigations::Unsupported<'a>>;
    pub const fn global(self) -> mitigations::CpuMitigations;
    pub const fn smt(self) -> mitigations::SmtMitigations;
    pub const fn off(self) -> bool;
    pub const fn auto_nosmt(self) -> bool;
    pub const fn attack_vector_mitigated(self, vector: mitigations::AttackVector) -> bool;
}
// Display for Mitigations: Linux `cpu_print_attack_vectors`.
pub fn mitigations::parse_cmdline<'a>(
    tokens: impl Iterator<Item = &'a str>,
    attack_vectors: bool,
    unsupported: impl FnMut(mitigations::Unsupported<'a>),
) -> mitigations::Mitigations;
/// Record the selection: once, on the boot CPU, before any mitigation is
/// selected from it.
pub fn mitigations::select(mitigations: mitigations::Mitigations);
pub fn mitigations::selected() -> mitigations::Mitigations; // DEFAULT if never recorded
pub fn mitigations::cpu_mitigations_off() -> bool;
pub fn mitigations::cpu_mitigations_auto_nosmt() -> bool;
pub fn mitigations::cpu_attack_vector_mitigated(vector: mitigations::AttackVector) -> bool;

/// Spectre v2 (x86_64): what `mitigations=` leaves of the baseline. Linux
/// `should_mitigate_vuln`, `spectre_v2_select_mitigation` and
/// `spectre_v2_user_select_mitigation` for their `auto` commands.
#[cfg(target_arch = "x86_64")]
pub enum x86_64::spec_ctrl::Bug { SpectreV2, SpectreV2User, SpecStoreBypass, Mds, L1tf }
#[cfg(target_arch = "x86_64")]
pub fn x86_64::spec_ctrl::should_mitigate_vuln(
    bug: x86_64::spec_ctrl::Bug,
    mitigations: mitigations::Mitigations,
) -> bool;
#[cfg(target_arch = "x86_64")]
pub struct x86_64::spec_ctrl::SpectreV2Status {
    pub kernel: bool, // Automatic IBRS, else legacy IBRS
    pub stibp: bool,  // STIBP for every task
}
#[cfg(target_arch = "x86_64")]
pub fn x86_64::spec_ctrl::spectre_v2_select(
    mitigations: mitigations::Mitigations,
) -> x86_64::spec_ctrl::SpectreV2Status;
/// Select from `mitigations::selected()`: once, on the boot CPU, before
/// its first `configure_current_cpu`.
#[cfg(target_arch = "x86_64")]
pub fn x86_64::spec_ctrl::select_spectre_v2_mitigation() -> x86_64::spec_ctrl::SpectreV2Status;
#[cfg(target_arch = "x86_64")]
pub fn x86_64::spec_ctrl::spectre_v2_status() -> x86_64::spec_ctrl::SpectreV2Status;

/// Speculative Store Bypass (x86_64): one system-wide mode, selected on the
/// boot CPU before its first `configure_current_cpu`. Linux
/// `enum ssb_mitigation`, `ssb_parse_cmdline`, `ssb_select_mitigation`.
/// `auto` follows `mitigations::selected()`. See `cpu-security.md`.
#[cfg(target_arch = "x86_64")]
pub enum x86_64::spec_ctrl::SsbMode { None, Disable, Prctl, Seccomp }
#[cfg(target_arch = "x86_64")]
impl x86_64::spec_ctrl::SsbMode {
    pub const fn as_str(self) -> &'static str; // Linux `ssb_strings[]`
    pub const fn per_task(self) -> bool;       // Prctl | Seccomp
}
#[cfg(target_arch = "x86_64")]
pub struct x86_64::spec_ctrl::SsbStatus { pub mode: SsbMode, pub bug: bool }
#[cfg(target_arch = "x86_64")]
impl x86_64::spec_ctrl::SsbStatus {
    pub const fn report(self) -> &'static str; // "Not affected" without the flaw
}
#[cfg(target_arch = "x86_64")]
pub enum x86_64::spec_ctrl::SsbCmd { Auto, On, Off, Prctl, Seccomp }
#[cfg(target_arch = "x86_64")]
pub struct x86_64::spec_ctrl::SsbCmdline<'a> {
    pub cmd: SsbCmd, pub ignored: Option<&'a str>,
}
/// `spec_store_bypass_disable=` / `nospec_store_bypass_disable` from the
/// command line's whitespace-separated tokens.
#[cfg(target_arch = "x86_64")]
pub fn x86_64::spec_ctrl::parse_ssb_cmdline<'a>(
    tokens: impl Iterator<Item = &'a str>,
) -> x86_64::spec_ctrl::SsbCmdline<'a>;
#[cfg(target_arch = "x86_64")]
pub fn x86_64::spec_ctrl::select_ssb_mitigation(cmd: SsbCmd) -> SsbStatus;
#[cfg(target_arch = "x86_64")]
pub fn x86_64::spec_ctrl::ssb_status() -> SsbStatus; // `auto` if never selected
#[cfg(target_arch = "x86_64")]
pub fn x86_64::spec_ctrl::spectre_v2_bug_present() -> bool;
/// Make this CPU's SSBD follow the incoming task (`TIF_SSBD`), in the
/// register of the system's `SsbdForm`. Writes it only when the task's
/// setting differs from the CPU's.
/// Safety: CPL0, on `cpu` itself, interrupts masked.
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::spec_ctrl::switch_task_ssbd(cpu: usize, ssbd: bool);
/// The setting `cpu`'s task switch last applied (its compare mirror).
#[cfg(target_arch = "x86_64")]
pub fn x86_64::spec_ctrl::task_ssbd(cpu: usize) -> bool;

/// Where SSBD lives: `IA32_SPEC_CTRL`, AMD's paravirtual `VIRT_SPEC_CTRL`,
/// or a family-specific bit of AMD's `LS_CFG`, which the threads of a Zen
/// core share. Linux `X86_FEATURE_{SPEC_CTRL_SSBD,AMD_SSBD,VIRT_SSBD,
/// LS_CFG_SSBD}`. One value for the system. See `cpu-security.md`.
#[cfg(target_arch = "x86_64")]
pub const x86_64::amd_ssbd::MSR_AMD64_VIRT_SPEC_CTRL: u32 = 0xC001_011F;
#[cfg(target_arch = "x86_64")]
pub enum x86_64::amd_ssbd::SsbdForm {
    None, SpecCtrl, VirtSpecCtrl, LsCfg { bit: u8, core_shared: bool },
}
#[cfg(target_arch = "x86_64")]
impl x86_64::amd_ssbd::SsbdForm {
    pub const fn msr(self) -> Option<u32>;
    pub const fn mask(self) -> u64;
    pub const fn is_amd(self) -> bool; // VirtSpecCtrl | LsCfg
}
/// Select the form from the executing CPU; `select_ssb_mitigation` calls it
/// on the boot CPU. On an `LS_CFG` CPU it toggles the bit once.
#[cfg(target_arch = "x86_64")]
pub fn x86_64::amd_ssbd::select_form() -> x86_64::amd_ssbd::SsbdForm;
#[cfg(target_arch = "x86_64")]
pub fn x86_64::amd_ssbd::form() -> x86_64::amd_ssbd::SsbdForm;
/// Whether SSBD is in force for the executing thread, read from the form's
/// register (on a shared core: this thread's own hold). Safety: CPL0 on `cpu`.
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::amd_ssbd::thread_ssbd(cpu: usize) -> Option<bool>;

/// The MSRs a system sleep carries on the boot CPU: Linux
/// `pm_save_spec_msr` (`arch/x86/power/cpu.c`). SPEC_CTRL, TSX_CTRL,
/// TSX_FORCE_ABORT, MCU_OPT_CTRL, AMD LS_CFG and DE_CFG, each saved when
/// its `Gate` feature is present and the MSR reads.
#[cfg(target_arch = "x86_64")]
pub enum x86_64::pm_msr::Gate {
    SpecCtrl, TsxCtrl, TsxForceAbort, SrbdsCtrl, LsCfgSsbd, LfenceRdtsc,
}
#[cfg(target_arch = "x86_64")]
pub const x86_64::pm_msr::SAVED_MSRS: [(u32, x86_64::pm_msr::Gate); 6];
#[cfg(target_arch = "x86_64")]
pub struct x86_64::pm_msr::SavedMsrs { /* valid mask + values */ }
#[cfg(target_arch = "x86_64")]
impl x86_64::pm_msr::SavedMsrs {
    pub const EMPTY: Self;
    pub fn save(has: impl Fn(Gate) -> bool, read: impl Fn(u32) -> Result<u64, MsrFault>) -> Self;
    /// Writes every saved value back; returns the entries that did not
    /// read back as saved, one bit per `SAVED_MSRS` index.
    pub fn restore(
        &self,
        read: impl Fn(u32) -> Result<u64, MsrFault>,
        write: impl Fn(u32, u64) -> Result<(), MsrFault>,
    ) -> u8;
    pub fn value(&self, msr: u32) -> Option<u64>;
}
#[cfg(target_arch = "x86_64")]
pub fn x86_64::pm_msr::lost_bit(msr: u32) -> u8;
/// Called by `s3_resume::save_resume_context`. Safety: CPL0 on the CPU
/// that will wake, interrupts masked, no task switch before the sleep.
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::pm_msr::save_context();
/// Called by `s3_resume::s3_wake_continuation`, for S3 and for a restored
/// hibernation image. Re-runs the CPU's policy transition if SPEC_CTRL did
/// not take its saved value. Safety: CPL0 on the saving CPU, interrupts
/// masked, kernel page tables, IDT and per-CPU base live.
#[cfg(target_arch = "x86_64")]
pub unsafe fn x86_64::pm_msr::restore_context() -> u8;
#[cfg(target_arch = "x86_64")]
pub fn x86_64::pm_msr::saved_context() -> x86_64::pm_msr::SavedMsrs;

#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::alloc_counter_filtered(
    event: pmu::PmuEvent,
    os: bool,
    usr: bool,
) -> Result<pmu::PmuCounter, pmu::PmuError>;
// Sampling (pmu_sampling.rs): `hw_perf_event`'s sample_period, period_left,
// last_period, prev_count and count for each counter of a CPU, by sample slot
// (GP N = N, fixed N = 8 + N). x86_perf_event_set_period: periods longer than
// the counter are loaded in parts, `left < 2` becomes 2, and the CPU model's
// limit_period hook applies. Arming, pausing and reading run on the counter's
// CPU with interrupts masked. A counter is off from before it is loaded until
// its old status bit is clear. On AMD a counter that is turned off outside the
// overflow interrupt gets up to 50 us for the interrupt of an overflow it
// already had (amd_pmu_wait_on_overflow).
#[cfg(target_arch = "x86_64")]
pub struct pmu::SamplePeriod { period: u64, left: i64, last: u64 }
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::arm_sampling(
    counter: &pmu::PmuCounter,
    period: u64,
) -> Result<(), pmu::PmuError>;
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::arm_sampling_with_reload(
    counter: &pmu::PmuCounter,
    state: pmu::SamplePeriod,
) -> Result<(), pmu::PmuError>;
#[cfg(target_arch = "x86_64")]
pub fn pmu::check_sample_period(event: &HwEvent, period: u64) -> Result<(), pmu::PmuError>;
// The counter stands still afterwards; count and state say where.
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::pause_sampling(
    counter: &pmu::PmuCounter,
) -> Result<(), pmu::PmuError>;
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::sampling_count(counter: &pmu::PmuCounter) -> Result<u64, pmu::PmuError>;
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::sampling_state(
    counter: &pmu::PmuCounter,
) -> Result<pmu::SamplePeriod, pmu::PmuError>;
#[cfg(target_arch = "x86_64")]
pub fn pmu::disarm_sampling(counter: &pmu::PmuCounter);
// x86_pmu.handle_irq: acknowledges, loads the next period and passes each
// ended one to `client`, with the counters standing still where the PMU has a
// global control (Intel perfmon 2, AMD PerfMonV2). LVT-PC is unmasked early,
// in the middle or late as the CPU model needs. NMI-safe.
#[cfg(target_arch = "x86_64")]
pub trait pmu::PmiClient { unmask(), overflow(slot, last_period), deliver() }
#[cfg(target_arch = "x86_64")]
pub struct pmu::PmiOutcome { handled: u32, late_nmis: bool }
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::handle_overflow_interrupt(client: &mut impl pmu::PmiClient) -> pmu::PmiOutcome;
#[cfg(target_arch = "x86_64")]
pub fn pmu::take_loop_stuck() -> bool;   // "perfevents: irq loop stuck!"
// By slot of the current CPU, with interrupts masked or in the overflow
// interrupt; the same functions are in aarch64::pmu::sampling, where a slot is
// the counter's number (31 = the cycle counter).
pub fn disable_all() -> u64;             // perf_pmu_disable; the value for:
pub fn enable_all(control: u64);         // perf_pmu_enable
pub fn in_interrupt<T>(f: impl FnOnce() -> T) -> T;
pub fn stop_slot(slot: usize);           // pmu->stop, the event keeps the counter
pub fn start_slot(slot: usize);          // pmu->start; loads what passed zero
pub fn restart_slot(slot: usize, period: Option<u64>) -> bool; // __perf_event_period
pub fn set_slot_period(slot: usize, period: u64);              // perf_adjust_period
pub fn slot_period(cpu: usize, slot: usize) -> u64;            // sample_period
pub fn slot_last_period(cpu: usize, slot: usize) -> u64;       // last_period
pub fn slot_count(cpu: usize, slot: usize) -> u64;             // event->count
// The RDPMC index of a live counter (Linux `hwc->event_base_rdpmc`, and
// `INTEL_PMC_FIXED_RDPMC_METRICS` for a PERF_METRICS field): GP N = N, fixed
// N = N | 1 << 30, metrics = 1 << 29.
#[cfg(target_arch = "x86_64")]
pub const fn pmu::rdpmc_index(counter: &pmu::PmuCounter) -> u32;
// Linux `perf_clear_dirty_counters`: `release` marks the counter it frees
// dirty (`cpuc->dirty`); this zeroes the dirty counters of the current CPU no
// event holds now. CPL0, interrupts masked.
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::clear_dirty_counters();
// CR4.PCE (bit 8): RDPMC legal at CPL3.
#[cfg(target_arch = "x86_64")]
pub const x86_64::cr::CR4_PCE: u64;

// Counters of other PMUs than the core one (pmu_extra.rs): `alloc_extra` has
// one count on this CPU for what the event says, and gives a PmuCounter of the
// kind `Extra` that is read, sampled and released like any other. A register
// that counts by itself (`FreeCounter`: the TSC, APERF, ...) takes nothing and
// counts from the reading at that moment. `MsrEvent` is the `msr` PMU's table
// (msr.c); an event is present if CPUID says so and the register can be read.
pub unsafe fn pmu::alloc_extra(event: &pmu_extra::ExtraEvent)
    -> Result<pmu::PmuCounter, pmu::PmuError>;
pub fn pmu::PmuCounter::runs_by_itself(&self) -> bool;   // of such a register
// `FreeEvents` is such a PMU's table on this machine, by event number.
// `ExtraEvent::wraps` says that somebody has to look at the counter from time to
// time.
// The energy counters (pmu_rapl.rs, rapl.c): `init` finds, by the CPU's model or
// on AMD by CPUID, the registers behind `power` and `power_core` and their units.
pub fn pmu_rapl::init() -> Option<pmu_rapl::Rapl>;
// The idle-state residencies (pmu_cstate.rs, intel/cstate.c), by the CPU's model
// and never under a hypervisor.
pub fn pmu_cstate::init() -> Option<pmu_cstate::Cstates>;
// AMD's counters outside the cores (pmu_uncore.rs, amd/uncore.c). `init` finds
// them by CPUID, `Uncore::event` is event_init. The units are shared, so the
// caller says which one (`instance`) and has one CPU of it use the event. A
// memory controller's counter stops at its end and is set back in time by
// `pmu::rebase`, to be called with each reading that was counted.
pub fn pmu_uncore::init() -> Option<pmu_uncore::Uncore>;
pub fn pmu::rebase(counter: &pmu::PmuCounter, now: u64) -> u64;
// AMD IBS (pmu_ibs.rs): the fetch and the op unit are the sampling slots after
// the core PMU's, for every function above that takes a slot. `init` finds the
// units, `IbsModel::resolve` is perf_ibs_init, and `handle_interrupt` serves this
// CPU's units in the NMI. `lvt_offset` names the extended LVT entry that the
// caller has to route. A unit's count is as of its last overflow or stop.
pub fn pmu_ibs::init() -> Option<pmu_ibs::IbsModel>;
pub fn pmu_ibs::lvt_offset() -> Option<u8>;
pub fn pmu_ibs::handle_interrupt(user_mode: bool, client: &mut impl pmu_ibs::IbsClient) -> u32;
pub fn pmu::hold_slot(slot: usize) -> bool;    // stop a unit for the tick, then start_slot
pub fn pmu_extra::probe_msr(msr: u32, mask: u64, zero: bool) -> bool;  // perf_msr_probe
// AMD's branch records, version 2 (pmu_lbr.rs). `PmuCounter::branches` has a
// sampling counter use them: they run from `arm_sampling` to `pause_sampling`,
// with the filter of the counter that was armed last. `PmiClient::begin` is the
// interrupt's chance to read them (`read_stack`, NMI-safe if `read` is); the
// switch to a task and the first counter that wants them clear them
// (`on_switch_in`). What the hardware filter does not tell apart
// comes from the branch instruction, which `read` copies; fused instructions
// before it are stepped over by their length (insn_len.rs).
pub fn pmu_lbr::depth() -> usize;    // 0 without them
pub fn pmu_lbr::BranchFilter::new(branch_sample_type: u64)
    -> Result<pmu_lbr::BranchFilter, pmu::PmuError>;
pub fn pmu_lbr::in_use() -> bool;
pub fn pmu_lbr::on_switch_in();
pub fn pmu_lbr::read_stack(read: impl FnMut(u64, &mut [u8]) -> usize) -> pmu_lbr::BranchStack;
pub fn insn_len::Instruction::new(code: &[u8]) -> Option<insn_len::Instruction<'_>>;

// x86_64 hybrid core PMUs (Linux intel/core.c). pmu_hybrid: CorePmu
// {Cpu, Core, Atom}, Topology/topology(), ResolveError, CounterClass,
// HwEvent. pmu_events: per-PMU tables (intel_perfmon_event_map,
// glc/glp hw_cache_event_ids + extra regs, glc/grt/gen constraints).
#[cfg(target_arch = "x86_64")]
pub fn pmu_events::resolve_hardware(pmu: CorePmu, id: u64) -> Result<HwEvent, ResolveError>;
#[cfg(target_arch = "x86_64")]
pub fn pmu_events::resolve_cache(pmu: CorePmu, config: u64) -> Result<HwEvent, ResolveError>;
#[cfg(target_arch = "x86_64")]
pub fn pmu_events::resolve_raw(
    pmu: CorePmu, config: u64, config1: u64, config2: u64,
) -> Result<HwEvent, ResolveError>;
// Pure forms over an explicit pmu_events::PmuModel (CPUID 0xA facts):
// resolve_{hardware,cache,raw}_on, constraint_class, schedulable,
// extra_reg_for, alt_extra_reg.
#[cfg(target_arch = "x86_64")]
pub struct pmu::CounterInventory { pmu, version, gp_mask, fixed_mask, width,
    fixed_width, full_width_write, perf_metrics, metrics_clear }
#[cfg(target_arch = "x86_64")]
pub fn pmu::inventory_from(pmu: CorePmu, eax: u32, ecx: u32, edx: u32,
    perf_caps: u64, hypervisor: bool) -> Option<pmu::CounterInventory>;
#[cfg(target_arch = "x86_64")]
pub fn pmu::current_inventory() -> Option<pmu::CounterInventory>;
#[cfg(target_arch = "x86_64")]
pub enum pmu::CounterKind { Gp, Fixed, Slots, Metric }
// PmuCounter gains `kind`, `width`; `idx` is Linux hwc->idx (GP N, fixed
// 32+N, metric 48+N); PmuCounter::sample_slot() -> Option<usize> indexes
// the per-CPU sampling state (SAMPLE_SLOTS = 24).
#[cfg(target_arch = "x86_64")]
pub fn pmu::pick_counter(class: CounterClass, inv: &pmu::CounterInventory,
    gp_used: u32, fixed_used: u32, metric_used: u32)
    -> Result<(pmu::CounterKind, u8), pmu::PmuError>;
// `user_rdpmc == false` gives the counter Linux's counter-level RDPMC user
// disable (`ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE`, GP select bit 37;
// `INTEL_FIXED_0_RDPMC_USER_DISABLE`, IA32_FIXED_CTR_CTRL bit 33 + 4n) where
// `rdpmc_user_disable_supported()`: every rewrite of the GP select keeps it,
// release clears it. A PMU without the bit is never written one.
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::alloc_event(event: &HwEvent, os: bool, usr: bool, user_rdpmc: bool)
    -> Result<pmu::PmuCounter, pmu::PmuError>;
// Intel CPUID.(7,1):EAX[8] (ARCH_PERFMON_EXT) and CPUID.(0x23,0):EBX[2],
// read once per CPU.
#[cfg(target_arch = "x86_64")]
pub fn pmu::rdpmc_user_disable_supported() -> bool;
#[cfg(target_arch = "x86_64")]
pub const pmu::ARCH_PERFMON_EVENTSEL_RDPMC_USER_DISABLE: u64 = 1 << 37;
#[cfg(target_arch = "x86_64")]
pub fn pmu::counter_delta(counter: &pmu::PmuCounter, prev: u64, now: u64) -> u64;
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::read_topdown(counter: &pmu::PmuCounter)
    -> Result<(u64, u64), pmu::PmuError>; // (FIXED_CTR3, PERF_METRICS)
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::reset_topdown(counter: &pmu::PmuCounter) -> Result<(), pmu::PmuError>;
#[cfg(target_arch = "x86_64")]
pub unsafe fn pmu::restore_topdown(counter: &pmu::PmuCounter, slots: u64, metrics: u64)
    -> Result<(), pmu::PmuError>;
#[cfg(target_arch = "x86_64")]
pub fn pmu::topdown_value(counter: &pmu::PmuCounter, slots: u64, metrics: u64) -> u64;
#[cfg(target_arch = "x86_64")]
pub fn pmu::topdown_delta(counter: &pmu::PmuCounter, slots: u64, metrics: u64,
    last_slots: u64, last_metrics: u64) -> u64;
#[cfg(target_arch = "x86_64")]
// Caller supplies a mapped, device-typed virtual address. Current-CPU APIC
// mode selection and mapping ownership live in narf_interrupts::x86_64::apic.
pub unsafe fn pmi::program_lvt_pc(lapic_base: usize, vector: u8, nmi: bool, masked: bool);

// Arm PMUv3 (drivers/perf/arm_pmu.c, arm_pmuv3.c), described below.
#[cfg(target_arch = "aarch64")]
pub mod pmu {
    pub enum PmuError { NoPmu, NoFreeCounter, Stale, Unreachable }
    pub struct ArmPmu { pub name: String, pub type_: u32, pub cpus: CpuMask,
                        pub has_irq: bool, pub caps: pmu_events::PmuCaps,
                        pub mux_interval: narf_lib::perf_pmu::MuxInterval }
    pub struct PmuDesc { pub name: String, pub cpus: CpuMask, pub has_irq: bool,
                         pub cache_map: pmu_events::CacheMap }
    pub fn register(desc: PmuDesc) -> Option<&'static ArmPmu>;
    pub fn pmus() -> impl DoubleEndedIterator<Item = &'static ArmPmu>;
    pub fn pmu_by_type(type_: u32) -> Option<&'static ArmPmu>;
    pub fn available() -> bool;                  // this CPU has a PMUv3
    pub fn reset_current_cpu();                  // armv8pmu_reset
    pub fn cpu_pm_enter(); pub fn cpu_pm_exit(); // cpu_pm_pmu_notify

    pub struct Counter { pub cpu: u16, pub idx: u8, /* serial */ }
    impl Counter { pub const fn sample_slot(&self) -> usize; }
    pub struct SamplePeriod { pub period: u64, pub left: i64, pub last: u64 }
    impl SamplePeriod { pub const COUNTING: Self; pub const fn new(period: u64) -> Self; }
    pub fn alloc(config: &pmu_events::EventConfig) -> Result<Counter, PmuError>;
    pub fn start(c: &Counter, period: SamplePeriod) -> Result<(), PmuError>;
    pub fn update(c: &Counter) -> Result<(), PmuError>;
    pub fn count(c: &Counter) -> u64;
    pub fn user_base(c: &Counter) -> u64;
    pub fn sampling_state(c: &Counter) -> Option<SamplePeriod>;
    pub fn stop(c: &Counter) -> Result<(), PmuError>;
    pub fn release(c: Counter);                  // armpmu_del, on its CPU
    pub trait OverflowClient { fn overflow(&mut self, slot: usize, last_period: u64);
                               fn deliver(&mut self); }
    pub fn handle_irq(client: &mut impl OverflowClient) -> bool; // IRQ_HANDLED
    // A counter that EL0 reads was programmed anew, not by `start`.
    pub fn user_pages_stale(cpu: usize) -> bool;
    pub fn take_user_pages(cpu: usize) -> bool;
    pub fn used_counters(cpu: usize) -> u64;
    pub fn user_access() -> bool;                // kernel.perf_user_access
    pub fn set_user_access(enabled: bool);
}
// Pure: the event tables and `perf_event_attr` -> PMEVTYPER.
#[cfg(target_arch = "aarch64")]
pub mod pmu_events {
    pub struct PmuCaps { pub pmuver: u8, pub counters: u8, pub pmceid: u64,
                         pub pmceid_ext: u64, pub pmmir: u32, pub avoid_pmccntr: bool }
    impl PmuCaps { pub fn get_event_idx(&self, used: &mut u64, config: &EventConfig)
                       -> Option<u8>; /* counts, event_visible, threshold_max, .. */ }
    pub struct EventConfig { pub config_base: u64, pub long: bool, pub user_read: bool,
                             pub deferred: bool }
    pub enum MapError { NoEntry, Invalid, Unsupported } // ENOENT, EINVAL, EOPNOTSUPP
    pub fn event_config(caps: &PmuCaps, extra: CacheMap, attr: &EventAttr)
        -> Result<EventConfig, MapError>;
    pub static OF_DEVICE_IDS: [(&str, &str, CacheMap); 45];
    pub static EVENT_ATTRS: [(&str, u16); 88];
    pub static FORMAT_ATTRS: [(&str, &str); 6];
}

#[cfg(target_arch = "x86_64")]
pub mod amd_pstate {
    pub const MSR_AMD_CPPC_CAP1: u32 = 0xC001_02B0;
    pub const MSR_AMD_CPPC_ENABLE: u32 = 0xC001_02B1;
    pub const MSR_AMD_CPPC_CAP2: u32 = 0xC001_02B2;
    pub const MSR_AMD_CPPC_REQ: u32 = 0xC001_02B3;
    pub const MSR_AMD_CPPC_STATUS: u32 = 0xC001_02B4;

    pub fn read_caps() -> Option<Result<CppcCaps, MsrFault>>;
    pub fn read_status() -> Option<Result<u8, MsrFault>>;
pub fn amd_pstate_request(
        min_perf: u8,
        max_perf: u8,
        desired_perf: u8,
        epp: u8,
    ) -> Option<Result<(), MsrFault>>;
}

#[cfg(target_arch = "x86_64")]
pub mod cr {
    pub const CR0_TS: u64;
    pub const CR0_NW: u64;
    pub const CR0_CD: u64;
    pub const CR4_PGE: u64;
    pub unsafe fn read_cr0() -> u64;
    pub unsafe fn write_cr0(value: u64);
    pub unsafe fn set_task_switched();
    pub unsafe fn clear_task_switched();
}

/// User hardware breakpoints and block stepping (Linux `hw_breakpoint`,
/// `arch_install_hw_breakpoint`, `exc_debug_user`, `local_db_save`): a task's
/// DR0..DR3/DR7 and `DEBUGCTL.BTF`, armed by the scheduler while it runs.
/// Every DR and MSR access is fenced on both sides.
#[cfg(target_arch = "x86_64")]
pub mod debugreg {
    pub const DR6_RESERVED: u64; pub const DR_TRAP_BITS: u64; pub const DR_STEP: u64;
    pub struct TaskDebug; // new, set_breakpoints, dr7, virtual_dr6,
                          // set_virtual_dr6, note_triggered, blockstep,
                          // set_blockstep, unsafe switch_in(cpu)
    pub unsafe fn switch_out(cpu: usize);
    /// A breakpoint of the perf core: address, R/W and LEN as in DR7, and an
    /// address mask where `bpext()` (AMD `BPEXT`) says there can be one.
    pub struct PerfBreakpoint { addr: u64, control: u8, mask: u64 }
    pub fn bpext() -> bool;
    /// The perf core's breakpoints of this CPU, at most four. They take the
    /// registers that the running task's own leave free (`compose`: DR0..DR3,
    /// DR7 and which breakpoint each register has).
    pub unsafe fn set_perf_breakpoints(cpu: usize, perf: &[PerfBreakpoint]);
    pub fn compose(task_addr: [u64; 4], task_dr7: u64, perf: &[PerfBreakpoint])
        -> ([u64; 4], u64, [u8; 4]);
    /// Which of them DR6 says were hit, as a set, and the DR6 bits for them.
    pub fn perf_hits(dr6: u64) -> (u8, u64);
    pub fn task_dr7() -> u64;   // the running task's own
    pub fn armed() -> u64;      // everything
    /// Arm them again after a guest ran here: #VMEXIT leaves none enabled.
    pub unsafe fn rearm();
    /// Load all of them again on a CPU that comes back from a reset.
    pub unsafe fn restore(cpu: usize);
    pub unsafe fn user_trap_cleared_btf();
    pub unsafe fn read_reset_dr6() -> u64;
    /// A kernel-mode #DB's reasons (DR6 read and reset), with the trap bits
    /// of armed user breakpoints only.
    pub unsafe fn kernel_trap() -> u64;
    pub const fn enabled(dr7: u64) -> u64;
    /// DR7 clear while an NMI or a kernel-mode #DB is handled, when armed.
    pub struct NmiGuard; // enter(), Drop
}

/// User software step, breakpoints and watchpoints (Linux
/// `hw_breakpoint_control`, `enable_step_tsk`, `clear_os_lock`): a task's
/// EL0-only DBGB/DBGW slots and `MDSCR_EL1.MDE`/`SS`, armed by the scheduler
/// while it runs; `MDSCR_EL1.KDE` stays clear. Every system-register access is
/// fenced on both sides. The perf core's breakpoints have the slots that the task
/// leaves free. A task gets past one of them by a step with none of that kind on.
#[cfg(target_arch = "aarch64")]
pub mod aarch64::debug {
    pub const MAX_SLOTS: usize = 16;
    /// (breakpoint slots, watchpoint slots, DebugVer) of ID_AA64DFR0_EL1.
    pub fn slots() -> (usize, usize, u8);
    /// Allocates what each CPU that can run needs to have breakpoints, before
    /// the first is made. `false` when there is no memory.
    pub fn prepare() -> bool;
    pub struct TaskDebug; // new, set_step, step, set_slots(bps, wps),
                          // step_over(watch), stepped_over,
                          // unsafe switch_in(cpu)
    pub unsafe fn switch_out(cpu: usize);
    /// The type (0: a breakpoint) and the byte select of an EL0 breakpoint.
    pub struct PerfBreakpoint { addr: u64, control: u8, mask: u64 }
    pub unsafe fn set_perf_breakpoints(cpu: usize, perf: &[PerfBreakpoint]);
    /// The slots again after a reset (`hw_breakpoint_reset`).
    pub unsafe fn restore(cpu: usize);
    /// The numbers of the perf core's that an exception is for, and whether the
    /// task has one there.
    pub struct Hits { perf: u32, task: bool }
    pub fn breakpoints_at(pc: u64) -> Hits;
    pub fn watchpoints_at(addr: u64, store: bool) -> Hits;
}

/// Page Attribute Table, mirroring Linux `pat_bp_init` / `pat_cpu_init` /
/// `init_cache_modes` and the `cache_disable` / `cache_enable` sequence.
#[cfg(target_arch = "x86_64")]
pub mod pat {
    pub const MSR_IA32_PAT: u32 = 0x277;
    /// Linux full layout PAT_VALUE(WB, WC, UC_MINUS, UC, WB, WP, UC_MINUS, WT).
    pub const NARF_PAT: u64 = 0x0407_0506_0007_0106;
    /// Pentium Pro..M / Pentium 4 errata layout (PAT bit unused).
    pub const NARF_PAT_ERRATA: u64 = 0x0007_0106_0007_0106;
    /// Emulated table while PAT is disabled (WB, WT, UC-, UC).
    pub const PAT_DISABLED_EMULATION: u64 = 0x0007_0406_0007_0406;
    pub const PTE_PWT: u64; pub const PTE_PCD: u64;
    pub const PTE_PAT_4K: u64;    // bit 7
    pub const PTE_PAT_LARGE: u64; // bit 12
    pub enum CacheMode { Wb, Wc, UcMinus, Uc, Wt, Wp }
    pub enum PatError { Disabled, UnsupportedOnThisCpu, WriteFaulted, ReadbackMismatch }
    pub fn supported() -> bool;
    pub fn enabled() -> bool;
    pub fn programmed_value() -> u64;
    pub fn read() -> u64;
    /// Boot CPU, before APs: choose the layout, fill the cache-mode table,
    /// program this CPU. `Err(Disabled)` leaves WC degrading to UC-.
    pub unsafe fn bp_init() -> Result<(), PatError>;
    /// Every CPU (each AP at bring-up, the BSP again after S3): write the
    /// chosen value under CR0.CD=1 + WBINVD (unless self-snoop) + PGE-clear
    /// TLB flush, IRQs masked, then flush all TLB entries and require matching
    /// IA32_PAT readback. No-op if disabled.
    pub unsafe fn cpu_init() -> Result<(), PatError>;
    /// IA32_PAT read back on `cpu` after its last `cpu_init` (0 = never).
    pub fn recorded_cpu_value(cpu: usize) -> u64;
    /// Linux `cachemode2protval` for a 4 KiB leaf under the programmed
    /// layout; missing modes degrade to UC-. WB is always 0.
    pub fn cachemode2pte(mode: CacheMode) -> u64;
    pub const fn pte_bits_for(pat: u64, mode: CacheMode) -> u64;
    pub const fn protval_4k_2_large(bits: u64) -> u64;
    pub const fn protval_large_2_4k(bits: u64) -> u64;
    pub const fn encode(pa: [u8; 8]) -> u64;
    pub const fn slot_type(pat: u64, index: u32) -> u8;
}

/// MAIR_EL1 layout programmed by frame boot.S (BSP) and smp_entry.S (APs).
#[cfg(target_arch = "aarch64")]
pub mod mair {
    pub const MAIR_ATTR_NORMAL: u64 = 0xFF;
    pub const MAIR_ATTR_DEVICE_NGNRE: u64 = 0x04;
    pub const MAIR_ATTR_NORMAL_TAGGED: u64 = 0xF0;
    pub const MAIR_ATTR_NORMAL_NC: u64 = 0x44;
    pub const MAIR_ATTR_DEVICE_NGNRNE: u64 = 0x00;
    pub const ATTR_IDX_NORMAL: u64 = 0;
    pub const ATTR_IDX_DEVICE_NGNRE: u64 = 1;
    pub const ATTR_IDX_NORMAL_TAGGED: u64 = 2;
    pub const ATTR_IDX_NORMAL_NC: u64 = 3;
    pub const ATTR_IDX_DEVICE_NGNRNE: u64 = 4;
    pub const MAIR_EL1_VALUE: u64 = 0x44F0_04FF;
    pub const fn attridx(attr: u64, idx: u64) -> u64;
    pub const fn attr_at(mair: u64, idx: u64) -> u64;
}
#[cfg(target_arch = "aarch64")]
pub unsafe fn aarch64::sysreg::read_mair_el1() -> u64;

#[cfg(target_arch = "x86_64")]
pub mod xsave {
    /// Selects x87/SSE/AVX/AVX-512/PKRU dependencies as complete groups;
    /// deliberately excludes opt-in AMX state.
    pub const fn default_xcr0_mask(supported: u64) -> u64;

    /// Standard-format bytes required by exactly `mask`, derived from
    /// CPUID.(0Dh,n) component offsets rather than the all-supported size.
    pub fn area_size_for_mask(mask: u64) -> usize;

    /// Select the fixed-size per-task save mask and standard-format save
    /// instruction once at boot. XSAVEOPT is selected only when advertised;
    /// otherwise task images use XSAVE, with FXSAVE as the no-XSAVE fallback.
    pub unsafe fn init_task_fpu();
    pub unsafe fn fpu_save(buf: *mut u8);
    pub unsafe fn fpu_restore(buf: *const u8);
    /// Whether tasks may use AVX-512, and whether an image that `fpu_save`
    /// made has such state in use.
    pub fn avx512_enabled() -> bool;
    pub unsafe fn saved_avx512(buf: *const u8) -> bool;
}

#[cfg(target_arch = "x86_64")]
pub mod kernel_fpu {
    /// Widest FP/SIMD encoding class a kernel section may execute;
    /// levels are cumulative (Sse < Avx < Avx512).
    pub enum SimdLevel { Sse, Avx, Avx512 }
    impl SimdLevel {
        /// XCR0 components the level requires; the AVX-512 opmask /
        /// ZMM_Hi256 / Hi16_ZMM group is all-or-nothing.
        pub const fn required_xcr0_mask(self) -> u64;
    }
    /// Why a section was refused; the closure did not run.
    pub enum Refusal {
        EmulationEnabled,
        OsFxsrClear,
        OsXsaveClear,
        ComponentsNotEnabled { required: u64, enabled: u64 },
        NestedTooDeep,
    }
    /// Run `f` with the FP/SIMD register file free up to `level`,
    /// preserving the interrupted image exactly (full enabled-mask
    /// XSAVE/XRSTOR, FXSAVE tier for SSE without XSAVE).
    /// Each fresh stack image uses plain XSAVE so repeated calls at the
    /// same address capture components left untouched since the last restore.
    /// Interrupts are masked for the section; nesting is counted
    /// per CPU and only the outermost section saves/restores;
    /// CR0.TS returns to its entry state.
    pub fn with_simd<R>(level: SimdLevel, f: impl FnOnce() -> R)
        -> Result<R, Refusal>;
    /// Whether `with_simd` would grant `level` now (probe once and
    /// cache the dispatch decision).
    pub fn available(level: SimdLevel) -> bool;
    pub fn enabled_mask() -> u64;
    pub fn depth() -> u32;
    pub fn in_kernel_fpu() -> bool;
}
```

## 4. Invariants & safety properties

- All trait methods marked `unsafe` require the caller to hold the
  equivalent capability in `capabilities/` once Stage 3 is in place.
- Feature-flag queries are monotonic: a flag that is absent at boot is
  absent forever.
- The HAL never allocates; callers pass in storage.
- **`DomainPrimitive::BACKEND` is part of the type-level contract.**
  Code that depends on a single-instruction rights flip (e.g.
  `scheduler/` direct context transfer) must either pin to
  `BACKEND == Pks` via `#[cfg(target_arch = "x86_64")]` or provide a
  fallback that accepts the MTE discipline cost. Treating the two as
  symmetric is a bug, not a simplification.
- **Allocation routing follows the code that runs, not the CPU.**
  `enter_domain_scope` sets the open shared-allocation windows aside with the
  domain, so code inside a scope allocates its own memory wherever the scope
  was opened, and `exit_domain_scope` puts both back. A task switch carries the
  whole `AllocRouting` and the `ModuleContext`. An interrupt body, an NMI, the service of a page fault
  that the kernel took, and the kernel's part of a tick's exit path run under
  `NeutralRouting` and leave the word as they found it before anything is
  rescheduled. Every change finds its CPU and touches that CPU's word with
  interrupts masked, or a task that moved in between would change the routing
  of whatever runs on the CPU it left.
- **Speculation policy is current-CPU scoped.** A transition masks and
  restores ordinary IRQ delivery, rejects nested transitions, updates only
  the executing CPU's hardware state, and publishes observable state only
  after write/read-back completion. Callers must pin/non-preempt the CPU;
  remote policy changes require a rendezvous. NMI/SError handlers must be
  correct under either the old or new policy. Disabling additionally requires
  policy authorisation and quiescence from protected-boundary entry. On x86,
  Protected prefers verified AMD Automatic IBRS and clears legacy IBRS only
  after AIBRSE is active; rejected AIBRSE writes retain legacy IBRS. Failed
  multi-MSR transitions attempt to restore the complete entry policy before
  publishing `Failed`.
- **x86 `SPEC_CTRL.SSBD` belongs to the selected Speculative Store Bypass
  mode, and in the per-task modes to the running task.** The mode is
  selected once on the boot CPU, before any CPU's first transition, and is
  read-only afterwards. The baseline owns the SSBD bit in every mode and
  sets it only in `SsbMode::Disable`. In `Prctl`/`Seccomp` a Protected
  transition verifies that the CPU takes and drops SSBD, arms that CPU's
  task switch with the verified baseline, and restores the running task's
  bit before returning; a CPU that advertises SSBD and fails the check is
  `Failed`. `switch_task_ssbd` runs only on its own CPU with interrupts
  masked, so it never interleaves with a transition, and it writes
  `SPEC_CTRL` only as `baseline | SSBD?` and only when the incoming task's
  setting differs from the CPU's. A raw `spec_ctrl::write` disarms the
  switch until the next transition. The invariant the scheduler relies on:
  while a CPU's installed task identity names task T, `SPEC_CTRL.SSBD` on
  that CPU equals T's setting as of that installation or T's last refresh.
- **The same holds for the AMD forms of SSBD, with one weakening on a
  shared core.** `VIRT_SPEC_CTRL` and the `LS_CFG` bit of families 15h and
  16h are per-thread registers and follow the rules above bit for bit. The
  `LS_CFG` bit of a Zen core is the OR of what its threads want
  (`amd_ssbd::CoreSsb`): a thread changes the count only for itself, on
  its own CPU with interrupts masked, and the register only under the
  core's lock, on the 0-to-1 and 1-to-0 edges; a policy transition writes
  what the count demands and never clears the bit under a sibling that
  wants it. So while a CPU's installed task identity names a task with
  SSBD, the core's bit is set; a task without SSBD may run with it set.
  A thread is linked to its core once and stays linked across offlining.
- **The mitigation selection is made once, before any CPU applies it.**
  The boot CPU records `mitigations=` (`mitigations::select`), then selects
  the Spectre v2 baseline and the Speculative Store Bypass mode from it,
  then runs its first `configure_current_cpu`; nothing writes any of the
  three afterwards. Every CPU's Protected transition applies the same
  selection, so `State::Protected` means "the selected baseline was
  verified on this CPU", which under `mitigations=off` is an empty one. A
  control the selection leaves out is still owned by the baseline and is
  cleared, never left as firmware set it.
- **A guest entry and exit carry the speculation barriers the CPU needs.**
  Both `svm::Vcpu::run_once` and the VMX run paths go through
  `x86_64::guest_spec::GuestEntry`: `begin` before any host MSR is swapped,
  `finish` right after the exit and before host interrupts open. The entry
  assembly clears the CPU's buffers after its last access to host data, and
  the exit assembly fills the return stack before its first `RET`. See
  `cpu-security.md`.
- **No host code runs on guest state around a guest entry.**
  `svm::Vcpu::run_once(vmcb)` clears GIF before it loads the guest's XCR0
  and vector registers and sets it only when all host state is back, so an
  interrupt or NMI waits until then; `vmcb` is the mapping it reads the exit
  code from, to raise an intercepted #MC on the host first. RFLAGS.IF is set
  across `VMRUN` itself and `V_INTR_MASKING` is set in every VMCB
  `build_vmcb` makes, so a physical interrupt ends the guest's turn whatever
  the guest's own IF is. The VMX run paths keep interrupts masked and load
  the CPU's GDTR again after every exit, which leaves its limit at 0xFFFF.
  Both dispatchers intercept #AC, #DB and #MC and give the first two back to
  the guest. The caller of either must have `CR0.TS` clear when it supplies
  XSAVE areas.
- **The guest's vector state is moved under the host's XCR0.** Both guest run
  paths save and restore both XSAVE areas with the whole `host_mask` while the
  host's XCR0 is loaded, and load the guest's XCR0 after that (before that on
  the way out). A guest may choose any XCR0 that `xsave::xcr0_valid` takes,
  fewer components than its image has in use included; the ones it turns off
  keep their contents. A new guest has the reset value, x87 alone.
- **The host's TSC_AUX names the CPU whenever host code runs.** On AMD the
  guest's RDTSCP exits, so TSC_AUX never changes, and CPUID offers no RDPID.
  On Intel the guest executes
  RDTSCP and RDPID itself, and the VM-entry and VM-exit MSR-load lists change
  TSC_AUX with the transition (`vmx_guest::write_tsc_aux_lists`).
  `vmx_guest::GuestVcpu::new` takes the page of the two lists; without one, or
  on a CPU without RDTSCP, the guest has neither instruction.
- **An exception does not lose the interrupt it interrupted.** When an
  intercepted exception ends an exit in which an external interrupt or NMI was
  being delivered, the exception goes to the guest first and `take_displaced`
  (of `svm::Vcpu` and `vmx_guest::GuestVcpu`) hands the interrupt back to the
  caller, which queues it again.
- **An NMI waits for the end of the guest's NMI handler.** Without virtual
  NMIs on AMD, `svm::inject_nmi` intercepts IRET and refuses another NMI until
  that IRET has executed. On Intel the CPU keeps that state.
- **Linear addresses a guest or VMM puts in an MSR are judged by the CPU's
  width** (`cpuid::linear_address_bits`: 57 bits with five-level paging, else
  48), as WRMSR does. `SYSENTER_ESP` and `SYSENTER_EIP` are made canonical
  instead of refused.
- **The boot CPU's speculation MSRs survive a system sleep.**
  `s3_resume::save_resume_context` saves Linux's `pm_save_spec_msr` list
  (`x86_64::pm_msr`) and `s3_wake_continuation` writes it back before the
  device resume hook runs, for S3 and for a restored hibernation image. A
  `SPEC_CTRL` that does not read back as saved re-runs the CPU's policy
  transition, so the published state is never one the wake did not verify.
  The application processors reapply their policy in their bring-up.
- **All domain / TLB / cache / MSR intrinsics are wrapped with
  `compiler_fence(SeqCst)` before and after the `asm!`.** Under fat
  LTO (see `build/` §4) the `"memory"` clobber alone is not enough
  to prevent reordering of loads/stores around a privileged write.
  The `DomainPrimitive` impls, `Mmu::invlpg`, `Mmu::tlb_flush`, and
  cache-maintenance helpers are the only supported paths to the
  underlying instructions; they all carry the double-fence discipline.
- **FSGSBASE is a per-CPU enable.** The BSP and every AP set
  `CR4.FSGSBASE` only after CPUID advertises it and before that CPU can run
  untrusted EL0. Every later CR4 mutation goes through the architecture helper
  and preserves the bit. FS-base reads/writes test the executing CPU's cached
  CR4 value and retain the fenced MSR fallback for unsupported CPUs.
- **XSAVEOPT never changes the task-image format or component mask.** Boot
  selects it only from CPUID.(0Dh,1):EAX[0], publishes that selection before
  the release-published XCR0 mask, and restores the resulting standard-format
  image with the same XRSTOR path as XSAVE.
  Callers must not reach around the HAL to raw `asm!`.
- **Kernel SIMD use goes through `kernel_fpu::with_simd`.** The
  kernel is soft-float; the only sanctioned way for kernel code to
  execute FP/SIMD instructions is a granted section, which masks
  interrupts (no preemption, migration, or same-CPU re-entry, so a
  switch can never save kernel-clobbered registers as a user image),
  saves/restores the full boot-enabled XSAVE mask (FXSAVE tier for
  SSE on a no-XSAVE CPU), counts nesting per CPU with only the
  outermost section saving, restores CR0.TS to its entry state so
  the scheduler's lazy user-FPU protocol is untouched, and refuses
  — without running the closure — any level whose CR0.EM /
  CR4.OSFXSR / CR4.OSXSAVE / XCR0-component requirements are not
  met. Sections are short and bounded, never entered from NMI, and
  the closure must not sleep, block, or unwind across the boundary.
- **CR0.TS transitions are fenced architecture operations.** `read_cr0`, the
  read-modify-write that sets TS, and `clts` carry the same compiler-fence
  discipline as other privileged state transitions. Callers may cache the
  scheduler-owned TS state only while execution is pinned to that CPU and must
  clear TS before XSAVE/XRSTOR or explicit kernel FP/SIMD use.
- **Guarded-copy recovery slots are CPU-isolated.** Each x86_64 CPU's probe
  descriptor occupies a complete cache line. Installing or clearing the
  recovery RIP for a user copy therefore cannot contend with, partially share,
  or perturb another CPU's fault-recovery publication; the existing
  per-CPU-only access rule and compiler fences remain unchanged.
- **Required features fail boot, optional features degrade.** Boot
  panics if any of these are absent: PKS (x86_64) or MTE (aarch64),
  invariant TSC / Generic Timer, x2APIC / GICv3. Optional features
  (UIPI, CET, MTE2, PAC) degrade to software fallbacks where feasible.
  The `build/` subsystem emits the required CPU-feature flags at
  compile time so LLVM can emit the right intrinsics (PKRS manipulation,
  MTE tag-set instructions); missing the flag is a build-time error,
  not a runtime check.

## 5. Architecture notes

### x86_64

- Boot mode: long mode, provided by `boot/` via Limine or multiboot2.
- Feature detection via `CPUID`: PKS (leaf 7), PKU, UIPI.
- IntCtrl: x2APIC preferred; fall back to xAPIC.
- Timer: TSC deadline preferred; fall back to LAPIC timer.
- `DomainPrimitive::BACKEND = Pks`. `save` / `restore` are single
  MSR accesses (`RDMSR` / `WRMSR IA32_PKRS`). `assign` edits PTE PK
  bits and invalidates the TLB entry (typically via per-page INVLPG,
  batched where possible). `set_rights` is one `WRMSR`.
- The private `kernel_switch` reads boot-stable PKS/PCIDE enablement from the
  architecture-maintained CR4 cache. An outgoing context already in the exact
  neutral FRAME state (`PKRS == 0`, or the FRAME root with FRAME PCID) is
  represented by inactive opaque domain state and does not rewrite the same
  privileged register. Non-neutral state still enters FRAME before the first
  outgoing-context store and is restored after the last incoming-context load.
- Rust PCID domain primitives consult a CPU-local CR4 snapshot maintained after
  every fenced `write_cr4`, rather than executing `MOV from CR4` in the hot
  path. A CPU whose PCIDE enable was skipped retains a zero/disabled snapshot,
  so the cache cannot authorize PCID-tagged CR3 or INVPCID operations on that
  CPU. The live control register remains the enforcement mechanism; the cache
  only avoids a read-side virtualization exit.
- Process-PCID readiness is a global post-SMP decision over a boot-only per-CPU
  capability bitmap. A CPU enters that bitmap only after CR4.PCIDE is live and
  CPUID advertises INVPCID, which is required to retire an inactive lifetime
  tag before reuse. The address-space allocator issues no nonzero process PCID
  unless every online CPU is present; the PCID value itself remains per-address-
  space and identical on every CPU. A later CPU re-entry must support both
  features and performs a local all-context invalidation before publishing
  itself online, covering process-tag retirements missed while it was offline.

### aarch64

- Boot mode: EL1, MMU off, little-endian.
- Feature detection via `ID_AA64*_EL1` registers: MTE (`ID_AA64PFR1_EL1.MTE`),
  PAC (`ID_AA64ISAR1_EL1.APA/API`).
- IntCtrl: GICv3 (with ITS where present) or GICv2. `Features::gicv3_sysreg`
  (`ID_AA64PFR0_EL1.GIC != 0`) says only whether the `ICC_*_EL1` system
  registers exist; the controller version is discovered from the devicetree
  by `interrupts::aarch64::gic::probe`. The `sysreg::*_icc_*` accessors are
  UNDEFINED without that interface and must only run on the GICv3 backend;
  the GICv2 CPU interface (`GICC_IAR` / `GICC_EOIR`) is reached through
  `aarch64::mmio::{read_u32, write_u32, write_u8}`, which carry
  `compiler_fence(SeqCst)` before and after the access (§4), exactly like
  the `ICC_*` accessors.
- Timer: generic timer (`CNTPCT_EL0`, `CNTP_CVAL_EL0`).
- `DomainPrimitive::BACKEND = Mte`. `save` / `restore` snapshot
  `SCTLR_EL1.TCF` and `TCR_EL1` MTE bits. `assign` writes tag storage
  for every 16-B granule in `region` via `STG` / `STGM`. `set_rights`
  has **no direct analogue to `WRMSR`** — it reconfigures `TCF` mode
  (sync / async / off) and relies on the pointer-tagging discipline in
  `memory/` §5 and `ipc/` §4 for the actual per-access check. A caller
  expecting PKS-style O(1) rights flip will be surprised on aarch64.

**PMUv3** (`pmu`, `pmu_events`; Linux `drivers/perf/arm_pmu.c` and
`arm_pmuv3.c`). There is one `ArmPmu` for each type of CPU, registered with the
CPUs, the interrupt and the name that firmware gives it, probed on one of them
(`__armv8pmu_probe_pmu`), with a type from 32 up. A `Counter` names a CPU, a
counter there (0..31, 31 the cycle counter) and its owner by a serial number;
all functions on one but `alloc` and `start` may be called on any CPU and run
on the counter's own through `narf_lib::smp_call`.

- `reset_current_cpu` (`armv8pmu_reset`) runs on every CPU that comes up,
  before its PMU interrupt is enabled, and in `cpu_pm_exit`: counters,
  interrupts and overflow bits are cleared, `PMCR_EL0` gets LC and, from
  PMUv3p5, LP.
- `alloc` places an event as `armv8pmu_get_event_idx` does: CPU cycles in the
  cycle counter while it is free, a 64-bit event in one PMUv3p5 counter or a
  chained pair, one that EL0 reads never in a pair. The dedicated instruction
  counter of Armv9.4 is not used, nor `PMUACR_EL1`; NARF's EL2 setup leaves
  both trapped.
- Every counter runs from below its overflow with its interrupt on, sampling
  or not. `update` and the interrupt add what it counted to a 64-bit count, so
  a wrap loses nothing (`armpmu_event_update`, `armpmu_event_set_period`). An
  event has a `SamplePeriod` that it takes from counter to counter: any period
  from 1 to 2^63 - 1, a long one loaded in parts, and what an overflow was late
  comes off the next period.
- `handle_irq` stops the PMU while it works (`armv8pmu_handle_irq`), updates
  and programs only the counters that overflowed, passes the sampling periods
  that ended to its client, and acknowledges and ignores the overflow of a
  counter that has no owner. It takes no lock and allocates nothing.
- `sampling` is the same state by slot, for the perf core on the counter's own
  CPU: the client throttles and adjusts there while the counters stand still,
  and the tick inside `disable_all` and `enable_all`, which change nothing in
  the periods. A counter that `stop` or `release` stopped for its event to leave
  it is started again by `start` alone.
- EL0 may read the counters (`PMUSERENR_EL0.{ER,CR}`) on a CPU while an event
  with `config1:rdpmc` has a counter there and `kernel.perf_user_access` is 1;
  the counters no event has are zeroed first.

## 6. Dependencies

- **Consumes:** `boot/` (entry state), nothing from other subsystems.
- **Provides to:** every other subsystem. This spec is a fan-out root.

## 7. Stage assignment

Stage 1 (minimal trait + per-arch stubs sufficient to boot & print), Stage 2
(full surface: PKS/MTE, UIPI/GICv3 ITS, cache ops).

## 8. Resolved decisions

### 8.1 Raw MSR/system-register access (resolved)

**Decision (was open):** **typed helpers only** for the public
surface; raw MSR/MRS access is `pub(crate)` inside `arch/` and
gated behind specific Cap kinds for any escapee path.

The typed-helper layer wraps every privileged register the
kernel actually uses (PKRS, IA32_APIC_*, IA32_UINTR_*,
SCTLR_EL1, TCR_EL1, TTBR0/1_EL1, GICR_*, etc.). Adding a new
register goes through:

1. Add a typed accessor in `arch/x86_64/msr.rs` or
   `arch/aarch64/sysreg.rs`.
2. If a driver needs it, expose via SDK at `@v0`.
3. If it's TCB-only (e.g. PKRS), keep `pub(crate)` and let
   `frame/` and `interrupts/` consume it.

Raw `WRMSR` / `MSR` from outside `arch/` is a build-time error
(rejected by the `xtask check-driver-isolation` SDK gate).

### 8.2 Crate layout (resolved)

**Decision (was open):** **single `narf-arch` crate with
`#[cfg(target_arch = "...")]` modules**, not separate per-arch
crates.

Rationale: the trait surface is shared; per-arch modules
implement it. Two crates would require either (a) a third
`narf-arch-trait` crate with no implementation (extra
indirection, slower compile), or (b) duplicated trait
definitions (maintenance burden). The `#[cfg]` approach has
been working; promote to permanent.

The internal layout (already in code as of `arch/src/`):

```text
arch/
  src/
    lib.rs              # public API + re-exports
    barrier.rs          # DMA barriers against a bus-mastering device
    mmio.rs             # arch-portable MMIO accessors
    percpu.rs           # arch-portable per-CPU primitives
    x86_64/
      mod.rs
      asm.rs            # halt_until_irq, idle_halt_then_disable, sti/cli
      msr.rs            # typed MSR accessors
      io_port.rs        # in/out instructions
      cr.rs             # CR0..4 access
      ...
    aarch64/
      mod.rs
      asm.rs            # halt_until_irq, idle_halt_then_disable, wfi
      sysreg.rs         # typed system-register accessors
      ...
```

### 8.3 The canonical idle primitive

**Decision:** `arch::idle_halt_then_disable()` is the spec's
mandated way to wait-for-condition. The previously-existing
`halt_until_irq()` has the documented check-halt race for
condition-loop use; new code uses `idle_halt_then_disable`
in the canonical pattern:

```text
cli;
while !condition() {
    idle_halt_then_disable();   // sti;hlt;cli (atomic)
}
sti;
```

Mirrors Linux's `default_idle` (`raw_safe_halt` then
`raw_local_irq_disable`). On x86_64: `sti;hlt;cli`. On
aarch64: `msr DAIFClr,#2; wfi; msr DAIFSet,#2`.

`halt_until_irq()` is retained for opportunistic-idle paths
(scheduler runs out of work) where a missed wake just means
the next condition check spins; it's documented as racy and
must not be used in correctness-critical condition loops.

### 8.4 MMIO accessor discipline

**Decision:** all driver-side MMIO goes through
`arch::mmio::{read8,16,32, write8,16,32}` which:

- Are `unsafe fn` (caller asserts the address is mapped).
- Use `core::ptr::read_volatile` / `write_volatile`.
- On x86_64: emit a `compiler_fence(SeqCst)` before and after.
- On aarch64: emit `dmb oshld` after a load, `dmb oshst`
  before / `dsb st` after a store — the equivalent of x86's
  TSO ordering for MMIO, against a PCI device, which observes
  memory from the outer-shareable domain.

Descriptors and payload in coherent DMA memory are ordered with
`arch::barrier::{dma_wmb, dma_rmb, dma_mb}` (Linux names and
strength: `dmb osh{st,ld,}` on aarch64; a compiler barrier, and a
real fence for `dma_mb`, on x86_64). `compiler_fence` is not a
barrier for a device: it emits nothing on aarch64, where the CPU
reorders the accesses it kept in order. Drivers that also build as
a module take the same functions from `narf_driver_macros::barrier`.

Drivers do not write inline `read_volatile` / `write_volatile`
calls; the driver-isolation gate rejects such calls in driver
crates. (See `drivers/spec` §3 for the gate.)

## 9. ABI versioning

`narf-arch` re-exports through `narf-driver-sdk` at `@v0`:

- `mmio::read8/16/32`, `mmio::write8/16/32`
- `barrier::dma_wmb`, `barrier::dma_rmb`, `barrier::dma_mb`
- `idle_halt_then_disable`
- `halt_until_irq`
- `interrupts_enabled`
- `enable_interrupts` / `disable_interrupts` (slow-path
  drivers' explicit IRQ control; most drivers shouldn't touch
  these directly)

`ARCH_ABI_MAJOR = 1`, `ARCH_ABI_MINOR = 0`. Adding a new MMIO
width (`read64`/`write64`) is a minor bump. Removing or
changing existing semantics is a major bump.

## 10. Open questions

(none — all v0.2 questions resolved in §8)
