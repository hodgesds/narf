# PKS hardware verification

Status: **instrument landed, silicon verdict outstanding.** Nothing in
this document claims PKS enforcement has passed on real hardware. It
records what the design assumes, what CI actually exercises, and the
run that closes the gap.

## What the design assumes

Supervisor protection keys (PKS) are the x86_64 domain enforcer
(`arch/src/x86_64/pks.rs`):

- `CPUID(7,0).ECX[31]` advertises PKS. The boot path gates on it
  before touching anything (`frame/src/bare_main.rs`); absent the
  bit, the PCID backend is selected instead.
- `CR4.PKS` (bit 24) enables the feature. This is not `CR4.PKE`
  (bit 22), which gates user-mode PKU/`PKRU`; the kernel sets both
  independently, each on its own CPUID bit.
- `IA32_PKRS` (MSR `0x6E1`) holds two rights bits per key — WD
  (write-disable) and AD (access-disable) — for 16 keys. PTE bits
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
  rather than denied, and why that encoding alone does not close
  FRAME: the trap stacks would still need to be domain-keyed.
- Every AP must mirror the BSP's `CR4.PKS` and install neutral
  PKRS **before** its IDT goes live. The trap prefix decides from
  the per-CPU cached CR4 whether to RDMSR `IA32_PKRS`; an AP that
  loaded the IDT first could take an errata `#GP` probe or an NMI
  into a prefix that touches a not-yet-existent MSR and `#GP`
  recursively. That ordering lives in `frame/src/x86_64/smp.rs`
  step 1.05 and is a silicon-timing property, not a logic one.

## What CI exercises, and what it masks

QEMU TCG has emulated PKS since 6.0, and CI's `-cpu max` advertises
it, so a TCG kernel-test boot can select the PKS backend and take
real `PF_PK` faults. A KVM boot instead inherits the runner's
silicon: on AMD or pre-Sapphire-Rapids Intel there is no PKS, the
PCID backend is selected, and every PKS-gated smoke skips. Which of
those a given CI run did is visible in its boot log
(`features: ... pks=true/false`, `domain enforcer: ...`) and must
be checked before citing a green run as PKS coverage.

Even a TCG pass masks the silicon-specific surface:

- errata and firmware masking of the CPUID bit or the MSR;
- AP bring-up ordering against a live IDT (above);
- S3 resume re-arming (`arch/src/x86_64/s3_resume.rs`);
- VMX entry/exit loading of `IA32_PKRS` for guests
  (`arch/src/x86_64/vmx.rs`);
- interaction with SMAP/SMEP, CET, and PKU state on the same CPU;
- the FRAME-closed trap-stack question, which no current encoding
  satisfies and the `FrameCloseGate` still refuses.

The pre-existing smokes also assert less than the contract:
`smoke_domain_heap_cross_domain_access_faults` checks only the
fault vector, not the `PF_PK`/`PF_W` error-code bits, and nothing
checked WD-only versus AD semantics or the per-CPU CR4 cache.

## The instrument

`modules/src/pks_verify.rs`, opt-in twice over because it is
diagnostics: the boot path runs it only when the kernel command
line carries `pks_verify`, and the `smoke_pks_verify` kernel-test
is the only other caller (the CI fixture, so the instrument cannot
rot). A default boot executes none of it.

Steps, each printing one structured serial line:

| Step | Proves |
| --- | --- |
| `cr4-pks` | Executing CPU's cached CR4 has PKS set (PKE reported, not required) |
| `ap-cr4-cache` | Every online CPU's cached CR4 carries PKS |
| `pkrs-roundtrip` | A written PKRS bitmap reads back bit-for-bit, upper bits zero |
| `domain-heap-alloc` | Domain-heap windows for keys 9/10 allocate and are protected |
| `own-domain-access` | Control: owner's window is RW inside its own scope |
| `cross-domain-read-denied` | Foreign read refuses with `PF_PK`, `PF_W` clear |
| `cross-domain-write-denied` | Foreign write refuses with `PF_PK` + `PF_W` |
| `wd-only-read-allowed-write-denied` | WD-only (the TCB-key shape): read ok, write refuses |
| `ad-read-denied` | AD set: even a read refuses |
| `pkrs-restored` | The run leaves PKRS exactly as it found it |

The cross-domain faults double as the trap-delivery check under
narrowed rights: the CPU reads the IDT/GDT/TSS and pushes the
frame with the interrupted PKRS before the entry stub widens it.

On a machine without PKS the run prints a single `SKIP` step and a
`VERDICT SKIP` line. That is the expected result on AMD silicon —
including P14s-class Ryzen laptops, which have no PKS and run the
PCID backend. A SKIP verifies nothing and must never be reported
as a pass. PKS silicon today means Sapphire Rapids or later Intel
server parts (and any later part that sets the CPUID bit — trust
the bit in the boot log, not the model name).

## The hardware run

1. Boot a PKS-capable machine with `pks_verify` on the kernel
   command line, serial console captured. No other flags needed;
   do not combine with `nosmp` on the first run — the AP check is
   part of the point. A second `nosmp` run is a useful bisection
   if the SMP run fails.
2. Confirm the boot log shows `pks=true` and
   `domain enforcer: pks` before the `pks-verify:` lines. If it
   shows the PCID enforcer, the machine (or firmware) is not
   exposing PKS and the verdict will be SKIP.
3. Expected output, in order (values will differ):

   ```text
   pks-verify: step=cr4-pks result=PASS cr4=0x... cr4_pke=... cpu=0
   pks-verify: step=ap-cr4-cache result=PASS cpus_with_cr4_pks=N/N
   pks-verify: step=pkrs-roundtrip result=PASS written=0x... readback=0x...
   pks-verify: step=domain-heap-alloc result=PASS owner_key=9 foreign_key=10 protected=true
   pks-verify: step=own-domain-access result=PASS write_vector=None read_vector=None
   pks-verify: step=cross-domain-read-denied result=PASS vector=Some(14) error_code=0x21
   pks-verify: step=cross-domain-write-denied result=PASS vector=Some(14) error_code=0x23
   pks-verify: step=wd-only-read-allowed-write-denied result=PASS read_vector=None write_vector=Some(14) write_error_code=0x23
   pks-verify: step=ad-read-denied result=PASS vector=Some(14) error_code=0x21
   pks-verify: step=pkrs-restored result=PASS initial=0x... final=0x...
   pks-verify: VERDICT PASS backend=Pks steps_passed=10/10
   ```

   `error_code=0x21` is `PF_P | PF_PK` (read refusal); `0x23` adds
   `PF_W` (write refusal). Any other error code, a missing step, or
   a hang after a step line is a finding: record the last step
   printed, the full serial log, CPU model/stepping, and firmware
   version before changing anything.
4. Repeat across a warm reboot. If the machine supports S3, a
   suspend/resume cycle followed by a second `pks_verify` boot is
   the resume check; the instrument does not yet re-run itself
   after resume in the same boot.

## Remainders this does not close

- **Live per-AP PKRS.** `ap-cr4-cache` reads the cache the trap
  prefix trusts, from the BSP. Reading each AP's live `IA32_PKRS`
  and taking a deliberate `PF_PK` fault on each AP needs a work
  function dispatched to every online CPU; that is the follow-up
  that turns the AP-ordering argument into a measurement.
- **FRAME-closed trap delivery.** The WD-only step proves the
  rights shape; it does not prove a trap can be delivered into a
  FRAME-closed scope, which additionally needs domain-keyed trap
  stacks in the TSS. The `FrameCloseGate` refusal stands until
  both exist and are verified together.
- **VMX guest PKRS, S3 in-boot re-verification, CET/SMAP
  interaction.** Named above; each needs its own step once the
  corresponding path is exercised on PKS silicon.
- **Performance.** No numbers are claimed here. The WRMSR-per-
  crossing cost on silicon versus the PCID CR3 swap is a separate
  measurement with its own protocol.
