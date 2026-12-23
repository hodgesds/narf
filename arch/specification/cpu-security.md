# cpu-security — CPU-side security hardening (Tier 2)

> Status: **v0.1** (Stage 5 land). Supplements
> `arch/specification/security-hardening.md` with the next-tier
> hardening surfaces for both arches.

This spec also defines the cross-architecture, per-CPU **baseline**
speculation policy in `arch::speculation`. The protected boot default maps to
AMD Automatic IBRS when advertised and accepted, otherwise legacy IBRS, plus
STIBP on x86_64; aarch64 uses PSTATE.SSBS. The `mitigations=` parameter can
deselect either half of that on x86_64 (see "`mitigations=`" below). SSBD is
not part of the x86_64
baseline unless the command line asks for it: it follows the running task
(see "Speculative Store Bypass" below). Automatic IBRS is enabled
through `IA32_EFER.AIBRSE` and legacy `IA32_SPEC_CTRL.IBRS` is then cleared, so
the privilege-transition protection does not penalise user-mode indirect
branches. A hypervisor that enumerates but rejects AIBRSE falls back to legacy
IBRS only if that control is available and the original EFER is restored.
The AMD extended leaves enumerate IBPB, IBRS, STIBP and architectural SSBD
independently. An AutoIBRS-only processor programs EFER without accessing
SPEC_CTRL. Every transition preserves unrelated MSR bits and verifies the selected
mechanism on each logical CPU. Unlike a boot-global switch, the API can later
be invoked by a pinned IPI/rendezvous on one selected CPU. Unsupported hardware
degrades explicitly; a transition whose privileged write or read-back cannot
be completed or rolled back is `State::Failed` and fails CPU bring-up.

`State::Protected` means the controls represented by this baseline were
verified, **not** that every speculative-execution vulnerability is mitigated.
On x86 without Automatic/enhanced IBRS, vendor guidance requires rewriting
IBRS after a less-privileged→more-privileged predictor transition; NARF does
not yet have that entry-stub hook or a retpoline build. IBPB between mutually
untrusted same-privilege tasks, RSB filling/PBRSB, BHI, Spectre-v1 gadget
hardening, MDS/TAA buffer clearing, and L1TF policy remain separate work
outside what "Guest entry and exit" below describes. The
status surface must not report those protections based on this baseline alone.

The transition masks ordinary IRQs and restores the entry mask exactly. This
prevents an IRQ handler from crossing a boundary mid-transition, while the
per-CPU atomic exclusion flag rejects recursive/NMI attempts. NMI/SError itself
cannot be masked and must tolerate either completed hardware policy. State is
published only after the hardware read-back. While a transition is underway,
or after a raw SPEC_CTRL write, the reported state is unconfigured. Disabling is an unsafe primitive:
the policy layer must prove the CPU is pinned, non-preemptible, authorised, and
quiescent from boundaries that require protection.

On x86, the interrupt subsystem can coordinate this primitive across all CPUs.
The host sysfs interface reports the current policy and can reapply a protected
baseline. Runtime requests to weaken the baseline still require a workload
isolation authority above the HAL.

### `mitigations=`

NARF reads Linux's global switch as Linux does (`kernel/cpu.c`,
`mitigations_parse_cmdline`), in `arch::mitigations`, on both architectures:

| `mitigations=` | global option | attack vectors mitigated | SMT mitigations |
|---|---|---|---|
| absent, or `auto` | `Auto` | user-to-kernel, user-to-user; on x86_64 also guest-to-host, guest-to-guest | `auto` |
| `auto,nosmt` | `AutoNosmt` | as `auto` | `on` |
| `off` | `Off` | none | `off` |

The two guest vectors start mitigated on x86_64, where NARF runs guests, and
unmitigated on aarch64, where it does not: Linux mitigates them when it is
built with KVM. On x86_64 (Linux
`CONFIG_ARCH_HAS_CPU_ATTACK_VECTORS`) a list of vectors to leave unmitigated
may follow the global option: `no_user_kernel`, `no_user_user`,
`no_guest_host`, `no_guest_guest`, and `no_cross_thread`, which turns the SMT
mitigations off. The details are Linux's: the global option is matched as a
prefix, the vector names exactly; an unknown vector stops the list and logs
`Unsupported mitigations options <name>`; anything else after the global
option logs `Unsupported mitigations=<value>, system may still be
vulnerable`; every occurrence on the command line is applied in order on top
of the previous ones, so `mitigations=auto` after `mitigations=off` does not
restore the vectors. Parsing stops at a standalone `--`. x86_64 logs Linux's
`Enabled attack vectors: ... SMT mitigations: ...` line at boot.

The boot CPU records the selection before it selects any mitigation, and
nothing changes it afterwards. What follows it on x86_64 (Linux
`should_mitigate_vuln`, `arch/x86/kernel/cpu/bugs.c`):

| mitigation | selected when | otherwise |
|---|---|---|
| kernel Spectre v2 (Automatic IBRS, else IBRS) | user-to-kernel or guest-to-host is mitigated | `EFER.AIBRSE` and `SPEC_CTRL.IBRS` are cleared; `spectre_v2` reads `Vulnerable; IBPB: disabled; STIBP: ...` |
| STIBP | user-to-user or guest-to-guest is mitigated, and SMT mitigations are not `off` | `SPEC_CTRL.STIBP` is cleared; `spectre_v2` reads `STIBP: disabled` |
| Speculative Store Bypass, `auto` | user-to-user is mitigated | mode `None`, `Vulnerable` |
| IBPB between vCPUs | user-to-user or guest-to-guest is mitigated | not issued |
| return stack fill on guest exit | user-to-kernel or guest-to-host is mitigated | not done |
| buffer clear on guest entry | any vector is mitigated | not done |
| L1D flush on guest entry | guest-to-host or guest-to-guest is mitigated | not done |

So `mitigations=off` leaves the kernel mitigation, STIBP and the per-task
SSBD control all off, and `prctl(PR_SET_SPECULATION_CTRL)` then answers as
Linux does for a system without them. A Speculative Store Bypass mode asked
for by name (`spec_store_bypass_disable=on`, `prctl`, `seccomp`) is not
second-guessed, as on Linux. Where Linux's `auto` makes STIBP conditional on
a prctl, NARF sets it for every task; conditional STIBP and IBPB
(`PR_SPEC_INDIRECT_BRANCH`) are not implemented.

`State::Protected` describes the selected baseline: under `mitigations=off`
a CPU is `Protected` with no control set, and the `vulnerabilities` files,
not `speculation_control`, say what that means. A deselected control is
still owned: the transition clears a value firmware left set. A CPU that
refuses to drop Automatic IBRS keeps it and reports it.

`auto,nosmt` is recorded and changes nothing else: on Linux it disables SMT
for MDS, TAA, MMIO Stale Data, L1TF and Retbleed, and NARF does not disable
SMT.

aarch64 parses and records the parameter. NARF's one arm64 mitigation there,
PSTATE.SSBS for Spectre v4, stays on under `mitigations=off` (Linux turns it
off, `spectre_v4_mitigations_off`): NARF has no arm64 mode that runs tasks
with speculative store bypass allowed. The boot log says so.

### Guest entry and exit (x86_64)

`x86_64::guest_spec` holds the barriers around `VMRUN`, `VMLAUNCH` and
`VMRESUME`. Each CPU's needs are probed once from its vendor, CPUID and
`IA32_ARCH_CAPABILITIES`; `mitigations=` then selects from them as in the
table above.

| barrier | needed by | Linux |
|---|---|---|
| IBPB before a CPU enters another vCPU than last time | Spectre v2, and IBPB enumerated | `switch_vcpu_ibpb` |
| `IA32_FLUSH_CMD` L1D flush before every entry | Intel without `RDCL_NO` and `SKIP_VMENTRY_L1DFLUSH`, and `L1D_FLUSH` enumerated | `kvm-intel.vmentry_l1d_flush=always` (Linux's default is `cond`) |
| `VERW` after the last host access before entry | Intel with `MD_CLEAR` and without `MDS_NO`, or with RTM and without `TAA_NO`; Intel with `RFDS_CLEAR` and without `RFDS_NO` | `CLEAR_CPU_BUFFERS` |
| 32-entry return stack fill after every exit | Spectre v2 | `FILL_RETURN_BUFFER`; Linux fills only without enhanced IBRS and retires one call where that has PBRSB, which the fill covers |
| `SPEC_CTRL` written again after every exit | a legacy IBRS baseline, no `IBRS_ALL` | `vmx_spec_ctrl_restore_host` |

General-purpose registers are zeroed after an exit once the guest's values
are stored. The guest runs with the host's `SPEC_CTRL`; a VMX guest cannot
access the MSR, and an SVM guest only under `V_SPEC_CTRL`, where the CPU
applies both values and restores the host's.

The `vulnerabilities` files do not claim these barriers.

### Speculative Store Bypass (x86_64)

NARF treats Speculative Store Bypass (Spectre v4) as Linux does
(`arch/x86/kernel/cpu/bugs.c`). The system runs in one mode, selected on the
boot CPU before any CPU applies its policy and never changed afterwards:

| `spec_store_bypass_disable=` | mode (`spec_ctrl::SsbMode`) | `SPEC_CTRL.SSBD` | `vulnerabilities/spec_store_bypass` and boot log |
|---|---|---|---|
| `off`, or `nospec_store_bypass_disable` | `None` | never set | `Vulnerable` |
| `on` | `Disable` | set in every CPU's baseline | `Mitigation: Speculative Store Bypass disabled` |
| `prctl`; `auto` or absent, unless `mitigations=` leaves the user-to-user vector unmitigated (then `None`) | `Prctl` | set while a task that asked for it runs | `Mitigation: Speculative Store Bypass disabled via prctl` |
| `seccomp` | `Seccomp` | as `Prctl`; a task entering seccomp without `SECCOMP_FILTER_FLAG_SPEC_ALLOW` is force-disabled | `Mitigation: Speculative Store Bypass disabled via prctl and seccomp` |

**The default is `Prctl`: a task is not protected against Speculative Store
Bypass unless it opts in** with `prctl(PR_SET_SPECULATION_CTRL,
PR_SPEC_STORE_BYPASS, ...)`, exactly as on Linux. SSBD costs every
store-to-load forward of every task; Linux made the same trade in 2018 and
NARF follows it. A deployment that wants the old always-on posture boots with
`spec_store_bypass_disable=on`.

Selection (`spec_ctrl::select_ssb_mitigation`, Linux `ssb_select_mitigation`):

- A CPU without the flaw is `None` and reports `Not affected`. The flaw
  (`X86_BUG_SPEC_STORE_BYPASS`) is assumed unless the CPU is on Linux's
  `NO_SSB` / `NO_SPECULATION` whitelist (AMD families 0fh to 12h, the
  Silvermont and Airmont Atoms, Knights Landing/Mill, the in-order Atoms) or
  enumerates `IA32_ARCH_CAPABILITIES.SSB_NO` or AMD `SSB_NO`
  (CPUID 8000_0008h EBX[26]).
- A CPU with the flaw and no SSBD control in any of the three forms below
  is `None` and reports `Vulnerable`, whatever the command line says.
- `spec_store_bypass_disable=` takes the last valid value; an unknown value is
  ignored and logged. `nospec_store_bypass_disable` anywhere on the line wins.
  Parameter names accept `-` for `_`, and parsing stops at a standalone `--`.

Where SSBD lives (`x86_64::amd_ssbd::SsbdForm`), selected on the boot CPU
with Linux's precedence (`init_speculation_control`, `bsp_init_amd`,
`bsp_init_hygon`):

| form | register | selected when | scope of the bit |
|---|---|---|---|
| `SpecCtrl` | `IA32_SPEC_CTRL` (48h) bit 2 | CPUID 7.0 EDX[31] (Intel `SPEC_CTRL_SSBD`) or 8000_0008h EBX[24] (`AMD_SSBD`; Zen 2 and later, including Zen 4) | logical CPU |
| `VirtSpecCtrl` | `VIRT_SPEC_CTRL` (C001_011Fh) bit 2 | otherwise, CPUID 8000_0008h EBX[25] (`VIRT_SSBD`: a guest) | virtual CPU |
| `LsCfg` | `LS_CFG` (C001_1020h) bit 54 / 33 / 10 | otherwise, AMD family 15h / 16h / 17h, and Hygon (bit 10), if the register carries the bit | logical CPU on 15h and 16h; **the core** on Zen (17h, Hygon) |
| `None` | | otherwise | |

`LS_CFG` is not enumerated. Linux takes the form if the register reads; NARF
also requires that the boot CPU's register takes and drops the bit, because
a mode NARF reports is one it verified, and a hypervisor that swallows the
write is not a mitigation. Such a system selects `None`.

The three forms follow the same rules. The baseline owns the bit: set on
every CPU in `Disable` (Linux `x86_amd_ssb_disable`), cleared otherwise,
including a value firmware left. A per-task mode first sees the register take
and drop the bit, then arms the CPU's task switch with the register's
verified base. A register that does not do as told fails the CPU's
transition. A CPU with one of the AMD forms and neither `SPEC_CTRL` nor
Automatic IBRS (families 15h and 16h, early Zen 1 microcode) is no longer
`Unsupported`: it has a baseline, which is its SSBD.

On Zen the `LS_CFG` bit belongs to the core, so its two threads cannot each
write it for their own task. NARF does what Linux does
(`amd_set_core_ssb_state`, `speculative_store_bypass_ht_init`): each thread
records whether it wants SSBD, the core counts the threads that do, the
first one to want it sets the bit and the last one to stop wanting it clears
it, under a per-core lock. A thread is linked to its core's count the first
time it applies a policy; cores are told apart by APIC ID without the SMT
bits, from the thread level of the extended topology leaf or, on Zen 1, from
CPUID 8000_001Eh. Consequences:

- A task without SSBD runs with it while its core's other thread runs a
  task that has it. That is Linux's behaviour and the only safe one.
- A policy transition on one thread never clears the bit while the other
  thread wants it: it skips the toggle and confirms the bit reads set.
- A thread that goes idle keeps its hold, because idle names no task and
  NARF switches SSBD only when a task identity is installed. The core's
  other thread then keeps running with SSBD until this thread runs a task
  without it. Linux drops the hold on the switch to its idle task.
- `Disable` holds the bit for every thread through the same count, so a
  runtime `Policy::Disabled` on one thread does not strip its sibling.

Per-task switching (`spec_ctrl::switch_task_ssbd`, Linux
`__speculation_ctrl_update`): in the per-task modes each CPU's policy
transition leaves SSBD clear in the baseline, verifies that the form's
register takes and drops the bit, records the verified baseline and arms
that CPU's task switch (`X86Controls::ssbd_switch`). A CPU that advertises
SSBD and does not honour it fails the transition. The scheduler then calls
`switch_task_ssbd` with the incoming task's `TIF_SSBD` whenever it installs a
task identity on a CPU; the function compares against the CPU's own mirror
of the running task's setting and writes the form's register (baseline, with
or without SSBD; on a Zen `LS_CFG` core, through the core's count) only when
they differ. A re-applied policy restores the running task's bit before it
returns. An unarmed CPU records requests and writes nothing.

### CPU flaws (x86_64)

`x86_64::cpu_bugs::CpuFacts::read()` samples what decides a CPU's flaws
(model, `IA32_ARCH_CAPABILITIES`, the AMD immunity bits), on that CPU.
`CpuFacts::bugs()` is Linux's `cpu_set_bug_bits` with its model tables: a
flaw of a whole class of CPUs is assumed unless the model or an immunity bit
rules it out, one of single models only where the model is listed.
`CpuBugs::names()` is the `bugs` line of `/proc/cpuinfo`. Not modelled:
`old_microcode`, which needs Linux's list of microcode revisions, and errata
that are not speculation flaws (`sysret_ss_attrs`, `null_seg` and others).

`CpuFacts::mitigation(bug, ibrs)` is the status of a flaw the CPU has, in the
words of Linux's `bugs.c`. NARF's own mitigations are those of Spectre v2 and
Speculative Store Bypass, above. The others are `Vulnerable`, except where
the hardware or its microcode is seen to help without the kernel:

| flaw | not `Vulnerable` when | reads |
|---|---|---|
| `tsx_async_abort` | TSX is not enumerated | `Mitigation: TSX disabled` |
| `srbds` | `MDS_NO`, no TSX and no MMIO Stale Data | `Mitigation: TSX disabled` |
| `srbds`, `gather_data_sampling` | `IA32_MCU_OPT_CTRL` shows the microcode mitigation on | `Mitigation: Microcode`, with ` (locked)` where it is |
| `srbds`, `gather_data_sampling` | under a hypervisor | `Unknown: Dependent on hypervisor status` |
| `retbleed` | Intel, enhanced IBRS enumerated and IBRS verified set | `Mitigation: Enhanced IBRS` |
| `itlb_multihit` | the CPU has no VMX | `KVM: Mitigation: VMX unsupported` |

Without the microcode for them, `srbds` and `gather_data_sampling` read
`Vulnerable: No microcode`; `itlb_multihit` reads `Processor vulnerable`;
`mds` carries Linux's SMT suffix. An Intel CPU whose IBRS is the legacy
control (`CpuFacts::legacy_ibrs`) is `Vulnerable` to Spectre v2 whatever
`SPEC_CTRL` holds, because that control protects the kernel only when every
kernel entry writes it. The boot CPU logs one line for each of its flaws
that Linux logs, under Linux's prefix, e.g. `MDS: Vulnerable`, after its
policy is applied, and `Meltdown: Vulnerable`, for which Linux has no such
line.

`kpti::detect()` reports the Meltdown part alone: `Posture::Native` on a CPU
without the flaw, `Posture::Vulnerable` on one with it. The boot log's
`KPTI=` and `narf_security::posture::REPORT` carry it.

### Page-table isolation (x86_64, not implemented)

Meltdown is closed only by running user mode on a page table without the
kernel's mappings. That is a change to every entry path and to the address
space, not a switch. It needs:

- **Two roots per address space.** `new_user_pml4` allocates one PML4 whose
  upper half is the kernel's. Isolation needs a second one that shares the
  user half and holds only the entry area. Linux allocates the pair as 8 KiB
  so that one bit of CR3 selects the half; every store to a user PML4 slot is
  made in both, and the kernel's copy is no-execute.
- **An entry area.** What the CPU reads before the switch must be mapped in
  the user root on every CPU: the IDT, that CPU's GDT, TSS and IST stacks,
  the entry and exit text, the scratch the `syscall` entry uses, and a small
  trampoline stack. `TSS.rsp0` and `gs:[8]` name the task's kernel stack
  today; they would name the trampoline, and entry would copy the frame to
  the task's stack after the switch. Nothing secret may live in the area.
- **A CR3 write on every way in and out.** `syscall`, the compat entries,
  `int 0x80`, interrupts and exceptions switch when they come from user mode,
  and the exits switch back last. NMI, #MC and #DB can arrive between the
  two, with either root live: they must save the CR3 they found and put it
  back, as they do for the GS base. `trap_entry.S` and `syscall.rs`
  already save and restore CR3 for the PCID domain enforcer, and the two
  uses have to be ordered.
- **TLB rules for two contexts.** With PCID each address space needs a user
  and a kernel tag (`allocate_process_context` hands out one), a flush has to
  reach both, and the one for the inactive tag is deferred to the return to
  user mode. Without PCID every crossing flushes. No kernel mapping may be
  global, except the entry area.
- **Selection and proof.** The boot CPU selects it from
  `CpuBug::Meltdown`, `mitigations=` and `pti=`/`nopti` before the first user
  address space exists; an unaffected CPU keeps the single root. `meltdown`
  then reads `Mitigation: PTI`. A test must walk the user root and find
  nothing of the kernel but the entry area.

The buffer-sampling flaws are separate from it: they need `VERW` on every
return to user mode and before idle, on the same exits.

### System sleep (x86_64)

A sleep loses the speculation controls on the boot CPU: firmware
re-initialises it on the way out of S3, and a hibernation image wakes on a
CPU the boot kernel configured for itself. The application processors run
their bring-up again, which reapplies their policy. The boot CPU follows
Linux instead (`arch/x86/power/cpu.c`): `x86_64::pm_msr` saves the MSRs of
`pm_save_spec_msr`'s list on the way down and writes them back on the way up.

| MSR | saved when (Linux feature) |
|---|---|
| `IA32_SPEC_CTRL` (48h) | the CPU has it (`MSR_SPEC_CTRL`) |
| `IA32_TSX_CTRL` (122h) | `IA32_ARCH_CAPABILITIES.TSX_CTRL` (`MSR_TSX_CTRL`) |
| `IA32_TSX_FORCE_ABORT` (10Fh) | CPUID 7.0 EDX[13] (`TSX_FORCE_ABORT`) |
| `IA32_MCU_OPT_CTRL` (123h) | CPUID 7.0 EDX[9] (`SRBDS_CTRL`) |
| AMD `LS_CFG` (C001_1020h) | the system's SSBD form is `LsCfg` (`LS_CFG_SSBD`) |
| AMD `DE_CFG` (C001_1029h) | AMD or Hygon (`LFENCE_RDTSC`) |

An MSR is saved only if its feature is present and it reads without a fault.
A Zen 4 CPU saves `SPEC_CTRL` and `DE_CFG`. Automatic IBRS lives in `EFER`,
which the wake trampoline already replays.

- **Save**: `s3_resume::save_resume_context`, which the S3 path and the
  hibernation capture both call, with interrupts masked on the boot CPU. The
  saved `SPEC_CTRL` includes the suspending task's SSBD bit; the wake returns
  to that task, so the value agrees with the CPU's task-switch state.
- **Restore**: `s3_resume::s3_wake_continuation`, after `IA32_PAT` and before
  the device resume hook, for an S3 wake and for a restored hibernation
  image alike (Linux `msr_restore_context`, the last step of
  `__restore_processor_state`).
- **Read-back**: the published state of a CPU promises a read-back. If
  `SPEC_CTRL` or `LS_CFG` does not take its saved value, the CPU's last
  policy transition runs again and either verifies the controls or publishes
  `Failed`. Linux does not look. `VIRT_SPEC_CTRL` is not on Linux's list, so
  a CPU whose SSBD is there always runs its transition again on the way up.

Linux reloads microcode on the boot CPU before it restores these MSRs,
because microcode provides some of them. NARF has no microcode reload on
resume; a write that faults for that reason is survived and, for
`SPEC_CTRL`, ends in the read-back path above.

A per-workload syscall/cgroup controller belongs above this HAL. It resolves policy
to a CPU set, pins or drains affected tasks, accounts for SMT siblings, then
runs `configure_current_cpu` through an IPI rendezvous on each target. It must
roll back already-changed CPUs if any target returns `Failed`, and it must not
expose the raw unsafe `Disabled` primitive directly to userspace.

This spec covers six facilities:

  * **PAC** (aarch64) — Pointer Authentication: signed return
    addresses + signed function pointers (APIA / APIB / APDA /
    APDB / APGA keys).
  * **BTI** (aarch64) — Branch Target Identification: every
    indirect branch must land on a `BTI` instruction.
  * **SSBS** (aarch64) — Speculative Store Bypass Safe runtime
    control.
  * **LAM** (Intel, Sapphire Rapids+) — Linear Address Masking:
    pointer tagging in the high VA bits.
  * **UINTR** (Intel) — User Interrupts: fast user-to-user IPI.
  * **KeyLocker** (Intel) — encrypt AES keys with a CPU-bound
    key.

## 1. aarch64 PAC

### 1.1 Detection

`ID_AA64ISAR1_EL1`:

| bits   | field   | meaning                             |
|--------|---------|-------------------------------------|
| 7:4    | APA     | Address auth (QARMA)                |
| 11:8   | API     | Address auth (impl-defined)         |
| 27:24  | GPA     | Generic auth (QARMA)                |
| 31:28  | GPI     | Generic auth (impl-defined)         |

`ID_AA64ISAR2_EL1.APA3`/`GPA3` adds QARMA3 alternates; v8.6+
adds enhanced PAC (FEAT_EPAC).

### 1.2 Keys

Per-CPU 128-bit keys live in pairs of 64-bit MSRs:

| MSR (op0/op1/CRn/CRm/op2)            | name        |
|--------------------------------------|-------------|
| `S3_0_C2_C1_0` / `_1`                | APIAKEY (low/high) |
| `S3_0_C2_C1_2` / `_3`                | APIBKEY     |
| `S3_0_C2_C2_0` / `_1`                | APDAKEY     |
| `S3_0_C2_C2_2` / `_3`                | APDBKEY     |
| `S3_0_C2_C3_0` / `_1`                | APGAKEY     |

Enable bits in `SCTLR_EL1`:

| bit | name  | enables                    |
|-----|-------|----------------------------|
| 13  | EnIB  | PACI{A,B} for instruction-B |
| 27  | EnDA  | PACD{A,B} data-A           |
| 30  | EnIA  | PACI{A,B} instruction-A    |
| 13  | EnDB  | data-B                     |

### 1.3 API

```rust
pub struct PacCaps {
    pub address_auth: bool,
    pub generic_auth: bool,
    pub enhanced:     bool,
}

pub fn caps() -> PacCaps;
pub unsafe fn write_apia_key(low: u64, high: u64);
pub unsafe fn write_apib_key(low: u64, high: u64);
pub unsafe fn write_apda_key(low: u64, high: u64);
pub unsafe fn write_apdb_key(low: u64, high: u64);
pub unsafe fn write_apga_key(low: u64, high: u64);
pub unsafe fn enable_keys(ia: bool, ib: bool, da: bool, db: bool);
```

## 2. aarch64 BTI

### 2.1 Detection

`ID_AA64PFR1_EL1.BT` (bits[3:0]) — 0 = absent, 1 = present.

### 2.2 Enforcement

Each translation-table descriptor has a "GP" bit (bits[50] of the
attribute field) that, when set, requires every indirect branch
landing on a page within that mapping to be either `bti j`,
`bti c`, `bti jc`, or a known-safe instruction. Otherwise `#BTI`
exception (synchronous).

### 2.3 API

```rust
pub fn caps() -> bool;             // ID_AA64PFR1_EL1.BT >= 1
```

Enabling per-page is a `memory/` page-table concern — this
module surfaces only the detection; the page-flag plumbing
lives where the page-table builder is.

## 3. aarch64 SSBS

### 3.1 Detection

`ID_AA64PFR1_EL1.SSBS` (bits[7:4]):

| value | meaning                                 |
|-------|-----------------------------------------|
| 0     | not present                             |
| 1     | SSBS supported (PSTATE.SSBS controllable)|
| 2     | + direct `MSR`/`MRS SSBS` instructions        |

### 3.2 Runtime control

`PSTATE.SSBS` is bit 12 of PSTATE. Its polarity is inverted relative
to x86 SSBD: **0 forbids** potentially exploitable speculative store bypass;
1 permits it. v8.5+ provides `MSR SSBS, #0/#1`
or via `MSR SCTLR_EL1.DSSBS`.

NARF enters EL0 with `SPSR_EL1` zero, so every task runs with
`PSTATE.SSBS` clear: the mitigation is always on where the CPU has SSBS.
That is Linux's `ssbd=force-on` policy (`arch/arm64/kernel/proton-pack.c`),
and `prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS)` answers as Linux
does under it: a task may ask for the mitigation it already has, and may not
turn it off. Linux's default, `ssbd=kernel`, runs user tasks with
`PSTATE.SSBS` set unless they opt in; NARF does not implement that policy,
nor the firmware (`ARCH_WORKAROUND_2`) mitigation for CPUs without SSBS. The
prctl answer does not consult Linux's list of cores that do not have the
flaw (`spectre_v4_safe_list`), which the sysfs attribute does
(`filesystem/src/sysfs/vulnerabilities_arm64.rs`): such a core without SSBS
reports `PR_SPEC_ENABLE` where Linux reports `PR_SPEC_NOT_AFFECTED`.

### 3.3 API

```rust
pub fn caps() -> u8;        // raw ID_AA64PFR1_EL1.SSBS field
pub unsafe fn enable();     // clears PSTATE.SSBS; then ISB
pub unsafe fn disable();    // sets PSTATE.SSBS; then ISB
pub unsafe fn is_enabled() -> bool; // true when PSTATE.SSBS == 0; caps() >= 2
```

### 3.4 Primary references

- [Arm A-profile register reference: SSBS](https://developer.arm.com/documentation/ddi0601/2025-12/AArch64-Registers/SSBS--Speculative-Store-Bypass-Safe)
- [Arm cache-speculation kernel mitigation detail](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Security%20update%2010%20September%2018/Kernel_Mitigations_Detail_v1.7.pdf)
- [Intel speculative-execution side-channel mitigations](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/speculative-execution-side-channel-mitigations.html)
- [Linux Spectre mitigation/status model](https://www.kernel.org/doc/html/v6.12/admin-guide/hw-vuln/spectre.html)
- [Linux per-task speculation-control API](https://docs.kernel.org/userspace-api/spec_ctrl.html)

## 4. Intel LAM

### 4.1 Detection

`CPUID(7, 1).EAX[26]` = LAM (Linear Address Masking).

### 4.2 Control

Per-mode enable bits:

| location          | bit  | enables                        |
|-------------------|------|--------------------------------|
| `CR3` (LAM_U48)   | 62   | user-mode 48-bit canonical (top 6 bits ignored) |
| `CR3` (LAM_U57)   | 61   | user-mode 57-bit canonical (top 6 bits ignored) |
| `CR4` (LAM_SUP)   | 28   | supervisor LAM enable           |

Only one of LAM_U48 / LAM_U57 may be active at a time.

### 4.3 API

```rust
pub fn supported() -> bool;
pub unsafe fn enable_user_lam_u48();
pub unsafe fn enable_user_lam_u57();
pub unsafe fn enable_supervisor_lam();
pub unsafe fn disable_user_lam();
```

## 5. Intel UINTR

### 5.1 Detection

`CPUID(7, 0).EDX[5]` = UINTR.

### 5.2 MSRs

| MSR    | name                          |
|--------|-------------------------------|
| 0x985  | IA32_UINTR_RR                 |
| 0x986  | IA32_UINTR_HANDLER            |
| 0x987  | IA32_UINTR_STACKADJUST        |
| 0x988  | IA32_UINTR_MISC               |
| 0x989  | IA32_UINTR_PD                 |
| 0x98A  | IA32_UINTR_TT                 |

### 5.3 Instructions

| insn         | meaning                              |
|--------------|--------------------------------------|
| `senduipi`   | send a user-IPI to a UPID             |
| `clui`       | clear UIF (mask user IRQs)            |
| `stui`       | set UIF                               |
| `testui`     | read UIF into CF                      |
| `uiret`      | return from user-IRQ handler          |

### 5.4 API

```rust
pub fn supported() -> bool;
pub unsafe fn install_handler(handler_va: u64);
pub unsafe fn install_pd(pd_phys: u64);
pub unsafe fn enable();
pub unsafe fn disable();
pub unsafe fn senduipi(upid_index: u32);
```

## 6. Intel KeyLocker

### 6.1 Detection

`CPUID(7, 0).ECX[23]` = KL (KeyLocker present).
`CPUID(0x19, 0)` enumerates the variants:

| bit | feature                                  |
|-----|------------------------------------------|
| 0   | AES_KLE (AES key-locker encrypt)         |
| 1   | reserved                                 |
| 2   | KL wide instructions                     |
| 3   | KL with hardware key support             |

### 6.2 Internal Wrap Key (IWKEY)

The IWKEY is a CPU-internal symmetric key the CPU uses to wrap
user-supplied AES keys into "handles." Userspace then computes
AES-128 / AES-256 against the handle without ever holding the
plaintext key.

`LOADIWKEY` instruction loads the IWKEY from XMM registers + a
128-bit IV. Caller-side IWKEY rotation is recommended periodically.

### 6.3 API

```rust
pub fn caps() -> u32;          // CPUID(0x19, 0).EAX bitmap
pub fn supported() -> bool;
```

Instruction wrappers for `LOADIWKEY` / `ENCODEKEY128` /
`ENCODEKEY256` / `AESENC128KL` etc. land when a userspace
crypto consumer needs them.

## 7. Test surface

| smoke                         | what it asserts                  |
|-------------------------------|----------------------------------|
| `pac_caps_aarch64`            | `caps()` field shape coherent    |
| `bti_caps_aarch64`            | `caps()` returns true / false    |
| `ssbs_caps_aarch64`           | raw value < 4                    |
| `lam_supported_path_x86_64`   | `supported()` non-panicking      |
| `uintr_supported_path_x86_64` | `supported()` non-panicking      |
| `keylocker_caps_x86_64`       | shape coherent                   |
| `cpu_bugs_match_linux`        | flaws per model as Linux lists   |
| `cpu_bug_status_claims_only_what_is_there` | `Vulnerable` unless hardware helps |

## 8. Out of scope (v0.1)

- Per-task PAC key reseeding at fork().
- Page-flag plumbing for BTI's GP bit in the page-table builder.
- LAM-aware syscall-arg sanitization.
- UINTR userspace handler shim + UPID allocator.
- KeyLocker IWKEY rotation policy.
