# PKS hardware verification

Status: **instrument landed, silicon verdict outstanding.** Nothing in
this document claims PKS enforcement has passed on real hardware. It
records what the design assumes, what CI actually exercises, and the
run that closes the gap. Every check below is implemented and wired
into the instrument; the only outstanding item is executing it on
PKS silicon, which is a hardware run, not code.

## What the design assumes

Supervisor protection keys (PKS) are the x86_64 domain enforcer
(`arch/src/x86_64/pks.rs`):

- `CPUID(7,0).ECX[31]` advertises PKS. The boot path gates on it
  before touching anything (`frame/src/bare_main.rs`); absent the
  bit, the PCID backend is selected instead.
- `CR4.PKS` (bit 24) enables the feature. This is not `CR4.PKE`
  (bit 22), which gates user-mode PKU/`PKRU`; the kernel sets both
  independently, each on its own CPUID bit.
- `IA32_PKRS` (MSR `0x6E1`) holds two rights bits per key — AD
  (access-disable, the lower one) and WD (write-disable) — for 16 keys. PTE bits
  59..=62 select the key a supervisor page belongs to. Key 0 is
  FRAME (ordinary kernel memory), key 15 is reclaimed as
  `FRAME_TCB` (IDT, GDT/TSS blocks, guarded trap stacks), keys
  9..=13 are the driver domains, key 14 is BPF.
- A denied supervisor access raises `#PF` on a present page with
  `PF_PK` (error-code bit 5) set; `PF_W` distinguishes the write
  refusal. `arch/src/x86_64/domain_fault.rs` classifies exactly
  that shape as a containable domain-enforcement fault.
- `IA32_PKRS` is per-logical-processor and has no XSAVE state, so
  the scheduler saves/restores it around context switches and trap
  entry widens it to interrupted ∪ {FRAME, TCB}
  (`pks::pkrs_for_trap_entry`, mirrored in `trap_entry.S`) before
  any Rust handler runs. Trap delivery itself — IDT gate, GDT
  descriptor, TSS stack pointers, the frame push — happens with
  the interrupted rights, which is why the FRAME-closed encoding
  (`pks::pkrs_for_frame_closed`) leaves the TCB key read-only
  rather than denied, and why gated entry swaps domain-keyed trap
  stacks into the TSS before narrowing
  (`BuiltinDomainScope::enter_gated`).
- Every AP must mirror the BSP's `CR4.PKS` and install neutral
  PKRS **before** its IDT goes live. The trap prefix decides from
  the per-CPU cached CR4 whether to RDMSR `IA32_PKRS`; an AP that
  loaded the IDT first could take an errata `#GP` probe or an NMI
  into a prefix that touches a not-yet-existent MSR and `#GP`
  recursively. That ordering lives in `frame/src/x86_64/smp.rs`
  step 1.05 and is a silicon-timing property, not a logic one.
- VMX guest PKRS is switched by hardware: every VM exit saves
  `IA32_PKRS` into the guest-state VMCS field (`0x2818`), the
  VM-entry load control (bit 22) loads it back, and the VM-exit
  load control (bit 29) loads the host-state field (`0x2C06`),
  which the host refreshes from the live MSR before every entry
  because domain scopes change it between exits. Both VMX paths
  (`vmx_run`, `vmx_guest`) take the pair whenever the part offers
  it; guest PKS (CPUID, `CR4.PKS`, the MSR) is exposed only then.
- S3 firmware resets `IA32_PKRS`; the wake trampoline replays the
  captured CR4+PKRS pair (`arch/src/x86_64/s3_resume.rs`), and
  the instrument's wake hook re-verifies that pair in the same
  boot before the suspending thread resumes.

## What CI exercises, and what it masks

QEMU TCG has emulated PKS since 6.0, and CI's `-cpu max` advertises
it, so a TCG kernel-test boot can select the PKS backend and take
real `PF_PK` faults. A KVM boot instead inherits the runner's
silicon: on AMD or pre-Sapphire-Rapids Intel there is no PKS, the
PCID backend is selected, and every PKS-gated smoke skips. Which of
those a given CI run did is visible in its boot log
(`features: ... pks=true/false`, `domain enforcer: ...`) and must
be checked before citing a green run as PKS coverage.

Even a TCG pass masks the silicon-specific surface: errata and
firmware masking of the CPUID bit or the MSR, AP bring-up ordering
against a live IDT, S3 firmware behaviour, VMX entry/exit loading
on a real part, and CET/SMAP interaction on silicon. That is what
the hardware run is for; the instrument below covers each of those
surfaces with a step that executes wherever the machine allows it
and prints `SKIP` with the reason where it does not.

The pre-existing smokes also assert less than the contract:
`smoke_domain_heap_cross_domain_access_faults` checks a read alone
(vector, `PF_P` and `PF_PK`), not a write with `PF_W`, and nothing
checked WD-only versus AD semantics or the per-CPU CR4 cache.

## The instrument

`modules/src/pks_verify.rs`, opt-in because it is diagnostics: the
boot path runs it only when the kernel command line carries
`pks_verify` (`pks_verify_perf` additionally runs the measurement
harness), and the `smoke_pks_verify` kernel-test is the only other
caller (the CI fixture, so the instrument cannot rot). A default
boot executes none of it.

Steps, each printing one structured serial line:

| Step | Proves |
| --- | --- |
| `cr4-pks` | Executing CPU's live and cached CR4 both have PKS set (PKE reported, not required) |
| `ap-cr4-cache` | Every online CPU's cached CR4 carries PKS |
| `pkrs-roundtrip` | A written PKRS bitmap reads back bit-for-bit, upper bits zero |
| `domain-heap-alloc` | Domain-heap windows for keys 9/10 allocate and are protected |
| `own-domain-access` | Control: owner's window is RW inside its own scope |
| `cross-domain-read-denied` | Foreign read refuses with `PF_PK`, `PF_W` clear |
| `cross-domain-write-denied` | Foreign write refuses with `PF_PK` + `PF_W` |
| `ap-live-pkrs-fault` | Work dispatched to every online CPU: live CR4.PKS, live PKRS readback, own access ok, deliberate cross-domain fault refused `0x21` on that CPU's trap stack, PKRS restored |
| `wd-only-read-allowed-write-denied` | WD-only (the TCB-key shape): read ok, write refuses |
| `ad-read-denied` | AD set: even a read refuses |
| `tcb-arena-keyed` | A fresh TCB-arena registry buffer: WD-only on key 15 reads ok, write refuses `PF_PK` (chunk really keyed FRAME_TCB, not FRAME/caller); chunk/keyed counts and fallback census in the line. `SKIP` naming confinement-off dedicated-FRAME state when keying is off |
| `frame-closed-trap-delivery` | Through `BuiltinDomainScope::enter_gated`: on a `Close` verdict, live PKRS is the FRAME-closed encoding and a foreign load faults `PF_PK` delivered through the read-only TCB tables onto the domain trap stack. While the gate refuses, `SKIP` with the missing-prerequisite mask |
| `smap-pks-interaction` | SMAP supported+enabled; inside a STAC window the foreign page still refuses `PF_PK` (AC does not bypass keys), own page reads, AC clear afterwards. `SKIP` if SMAP is not advertised |
| `cet-pks-interaction` | With CR4.CET live, `IA32_S_CET` reads back and the foreign fault still refuses `PF_PK` through trap delivery/recovery. `SKIP` while the kernel does not enable CET, with the CPU's CET caps in the line |
| `vmx-guest-pkrs` | Runs the VMX payload guest with distinct host/guest PKRS values: entry loads the guest field, every exit leaves the live host MSR at its pre-run value, the guest field reads back the mid-run value after the final exit. `SKIP` without VMX, with firmware-disabled VMX, or without the PKRS load controls |
| `s3-resume-rearm` | Registers the wake re-verification hook and leaks the windows it needs; after an S3 cycle the hook prints `s3-resume-reverify` (live CR4.PKS, PKRS vs the captured pre-suspend value, own access, deliberate fault) and defers a full instrument re-run to task context |
| `perf-harness` | Only under `pks_verify_perf`: cycle counts for empty loop, PKRS save/restore, domain-scope enter/exit and cross-domain fault recovery, one `pks-verify-perf:` line each |
| `pkrs-restored` | The run leaves PKRS exactly as it found it |

The cross-domain faults double as the trap-delivery check under
narrowed rights: the CPU reads the IDT/GDT/TSS and pushes the
frame with the interrupted PKRS before the entry stub widens it.
The FRAME-closed step arms its recoverable probe before entering
the scope, because the probe cell is FRAME memory and unreachable
once FRAME closes; inside the scope it touches only the domain
stack and the foreign window.

A step that cannot execute on the machine prints `SKIP` with the
reason and is counted in the verdict line's `steps_skipped`; a
`VERDICT PASS ... steps_skipped=N` with N > 0 is a pass of the
executed steps only, and each skip reason must be resolved before
claiming a full silicon proof. On a machine without PKS the run
prints a single `SKIP` step and a `VERDICT SKIP` line. That is the
expected result on AMD silicon — including P14s-class Ryzen
laptops, which have no PKS and run the PCID backend. A SKIP
verifies nothing and must never be reported as a pass. PKS silicon
today means Sapphire Rapids or later Intel server parts (and any
later part that sets the CPUID bit — trust the bit in the boot
log, not the model name).

Performance: the harness prints raw cycle counts from the run it
executed in and nothing else. No numbers are claimed in this
document; a silicon cost claim needs the harness run on that
silicon, repeated under the perf protocol
(`verification/specification/spec.md` §8). Under TCG the counts
measure the emulator.

## The hardware run

1. Boot a PKS-capable machine with `pks_verify` on the kernel
   command line, serial console captured. No other flags needed;
   do not combine with `nosmp` on the first run — the per-AP
   dispatch is part of the point. A second `nosmp` run is a useful
   bisection if the SMP run fails. Add `pks_verify_perf` (which
   implies the full run) for the measurement pass.
2. Confirm the boot log shows `pks=true` and
   `domain enforcer: pks` before the `pks-verify:` lines. If it
   shows the PCID enforcer, the machine (or firmware) is not
   exposing PKS and the verdict will be SKIP.
3. Expected output, in order (values will differ; `N` is the
   online CPU count):

   ```text
   pks-verify: step=cr4-pks result=PASS cr4_live=0x... cr4_cached=0x... cr4_pke=... cpu=0
   pks-verify: step=ap-cr4-cache result=PASS cpus_with_cr4_pks=N/N
   pks-verify: step=pkrs-roundtrip result=PASS written=0x... readback=0x...
   pks-verify: step=domain-heap-alloc result=PASS owner_key=9 foreign_key=10 protected=true
   pks-verify: step=own-domain-access result=PASS write_vector=None read_vector=None
   pks-verify: step=cross-domain-read-denied result=PASS vector=Some(14) error_code=0x21
   pks-verify: step=cross-domain-write-denied result=PASS vector=Some(14) error_code=0x23
   pks-verify: step=ap-live-pkrs-fault result=PASS cpus_verified=N/N
   pks-verify: step=wd-only-read-allowed-write-denied result=PASS read_vector=None write_vector=Some(14) write_error_code=0x23
   pks-verify: step=ad-read-denied result=PASS vector=Some(14) error_code=0x21
   pks-verify: step=frame-closed-trap-delivery result=SKIP detail=frame-close-gate-refused missing_mask=0x7f probe-armed-not-entered
   pks-verify: step=smap-pks-interaction result=PASS ac_inside=true ac_after=false cross_error_code=0x21
   pks-verify: step=cet-pks-interaction result=SKIP detail=cet-not-enabled-by-kernel shadow_stack=... ibt=...
   pks-verify: step=vmx-guest-pkrs result=PASS exits=... guest_pkrs_after=0xaaaaaaaa host_pkrs_after=0x... host_preserved_each_exit=true
   pks-verify: step=s3-resume-rearm result=PASS detail=wake-hook-registered resumes_so_far=0
   pks-verify: step=pkrs-restored result=PASS initial=0x... final=0x...
   pks-verify: VERDICT PASS backend=Pks steps_passed=14/14 steps_skipped=2
   ```

   `error_code=0x21` is `PF_P | PF_PK` (read refusal); `0x23` adds
   `PF_W` (write refusal). The two skips above are the expected
   shape today: the FRAME-close gate refuses until its
   prerequisite record legitimately flips, and the kernel does
   not enable CET yet. Any other error code, a missing step, an
   unexpected skip, or a hang after a step line is a finding:
   record the last step printed, the full serial log, CPU
   model/stepping, and firmware version before changing anything.
   Note the VMX step locks `IA32_FEATURE_CONTROL` with VMXON
   enabled if firmware left it unlocked, as the payload fixture
   does.
4. Repeat across a warm reboot. If the machine supports S3,
   suspend and resume in the same boot: the wake hook prints
   `step=s3-resume-reverify result=PASS resume=1 ...` during the
   resume, and a full second instrument run follows once tasks
   thaw. Both must pass; a `FAIL` there is a resume-path finding,
   not a reason to reboot and re-run.
5. For perf, boot once with `pks_verify_perf` and record the four
   `pks-verify-perf:` lines with the CPU model/stepping and
   firmware version. Repeat under the perf protocol before
   quoting any of it as a crossing cost.
