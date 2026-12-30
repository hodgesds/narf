# Frame Confinement — Design and Perf Gate (#4011 S5, with S6/S7)

Status: **slice 1 (key reclaim) on by default, trap-table TCB
tagging landed; FRAME still closed nowhere, perf gate still
open.** `DomainId::FRAME_TCB` names key 15, and
`frame_confinement` (on by default since #5408;
`frame_confinement=off` opts out) makes module placement refuse
the old `SCRATCH` fallback -- undeclared modules, explicit
`scratch`, and any key-15 alias fail to load instead of sharing
the TCB key. The trap-entry structures are now tagged with it:
IDT, BSP/AP GDT+TSS blocks, guarded IST/rsp0/hardirq stacks and
entry statics, on every kernel alias (`frame/src/x86_64/
tcb.rs`), and gated entry swaps in domain-keyed trap stacks.
That still gains no confinement by itself — every admitted
scope allows the TCB key read-write, so tagging changes no
access today; it is the prerequisite that lets a future closed
scope leave key 15 read-only. Opting out restores the SCRATCH
fallback and keys nothing. The remaining tagging (per-CPU GS
block, page tables, capability tables, registries), the
alias audit for those, and closure itself remain, and the perf
gate must still pass on PKS hardware before closure becomes a
default — neither the placement discipline nor the tagging ran
that gate. The opt-in `pks_verify` instrument
(`docs/PKS_VERIFICATION.md`) exists; its silicon verdict is
outstanding. Frame confinement is the slice
that turns cross-domain isolation into the README's stronger claim
("prevents them from freely accessing the frame"). Today
`enter_domain(FRAME, D)` re-allows key 0, and key 0 is what every
untagged page carries, so all ordinary kernel memory is RW from
inside any domain. This document records the design space, the
constraints that make it hard, and the perf gate any implementation
must pass before it becomes a default. No performance numbers are
claimed here; the gate defines how they will be measured.

## Why it is hard: the key budget is full

PKS gives 16 keys and all 16 are allocated
(`lib/src/id.rs`, security-model §4.1): FRAME 0, CAPS 1, MEMORY_MGR
2, SCHED 3, HOST 4, TRACER 5, KEYS 6, ACPI 7, USERSPACE_K 8,
DRIVER_0..4 9..13, BPF 14, SCRATCH 15. There is no free key for a
"frame TCB" tag distinct from key 0. Options, in order of
preference:

1. **Reclaim SCRATCH (15) as FRAME_TCB — done (slice 1, default
   on; trap-table tagging landed).** Undeclared modules refuse
   to load under `frame_confinement`, which frees the key for
   tagging. Tagged so far: IDT, GDT/TSS blocks, guarded trap
   stacks, entry statics. What remains of this option is the
   rest of the tagging: page tables, capability tables,
   scheduler runqueues, the module registry, the per-CPU GS
   block — then `enter_domain` allows only {D} plus a narrow
   ABI window (below), and FRAME execution allows {0, 15} plus
   whichever domain it is servicing.
   Cost: every page-table leaf for TCB memory must carry the key,
   including the direct-map aliases of the same frames — an
   untagged alias is a hole, so the alias audit is the bulk of the
   work, exactly as it was for module text.
2. **Merge OBSERVE into TRACER** (or CAPS into FRAME_TCB) and use
   the freed key the same way. Keeps SCRATCH; weakens an existing
   separation that was presumably deliberate. (Done for ACPI, not
   for FRAME_TCB: key 7 is `DomainId::ACPI` since the #4011 S4
   gap closure, observability merged into TRACER, so this option
   no longer frees a key.)
3. **Split key 0 by page class without a new key**: tag only the
   most sensitive TCB structures with an existing subsystem key
   (capability table already has CAPS; scheduler has SCHED) and
   deny those keys in domains — which `enter_domain` already does.
   This is incremental hardening, not confinement: the heap, page
   tables and registries stay reachable. Worth doing regardless;
   does not close S5.

Under PCID there is no key budget problem — confinement is slot
presence — but the shared-slot fan-out means the frame's mappings
are in every clone by construction. PCID frame confinement means
moving TCB structures into a confined slot (like the BPF windows)
and zeroing it in driver clones, which requires the TCB to not
need those structures while running on a driver clone.
Trap entry has since landed the save/switch half, scoped
rather than all-allow: x86_64 `trap_entry.S` saves the domain
rights, installs FRAME + TCB + every key the interrupted
context could access (denied keys stay denied) or swaps CR3 to
the FRAME clone before Rust runs, and restores the exact saved
rights on exit; dispatch then narrows each hard-IRQ handler to
its declared domain. The tables the CPU reads before the stub
runs are TCB-tagged, and gated entry swaps in domain-keyed
trap stacks, so the closed-scope trap path is constructed —
but it is unverified on PKS hardware, and FRAME + TCB stay
reachable in every scope today. That is not confinement yet,
and the gate in `BOUNDARY_DISCIPLINE.md` still refuses.

## The ABI crossing problem

A confined module still has to call the kernel. The export surface
is not the four functions DOMAIN_BACKENDS once listed; it is the
whole `kernel_abi!` table plus the kabi_* families (hundreds of
exports). The `kernel_abi!` table now crosses through an
in-Rust widen/re-narrow guard at each export entry
(`modules::kabi::KabiCrossing`): a no-op while scopes are
FRAME-open, widening a closed caller to FRAME + TCB + caller
domain for the export and re-narrowing on return. That is not
the gate-page construction below — the module calls the export
directly, so it does not stop a module jumping into frame code
it can already reach; it only makes the rights correct if
closure ever turns on. The guard also opens a shared-allocation
window on every backend: what an export makes is the kernel's,
and `narf_kmalloc` and the DMA exports name the caller's domain
themselves. Callback returns and workqueue dispatch
are not enumerated crossings yet. Every remaining crossing
needs one of:

- **PKRS narrowing per export**: a trampoline per export (or per
  export class) that widens rights for the call and narrows on
  return. The module must not be able to jump into the middle of
  the trampoline or forge the return; that needs the trampoline in
  a page the module can execute but not write, with the widening
  instruction unreachable except at the entry — the classic
  gate-page construction, and a new TCB component to review.
- **A shared ABI window**: kernel ABI code and its immediate data
  stay key 0 (reachable), everything else moves to FRAME_TCB.
  Simpler, no per-crossing cost, but the window is exactly the
  code a buggy module can corrupt through, and "immediate data"
  has a way of growing.
- **Message passing**: modules stop calling the kernel directly
  and use Narf-Ring submission. Cleanest isolation, largest ABI
  break; the cap system already models this for userspace.

Lean: shared ABI window first (it is option 1 with the window
drawn tight), gate-page trampolines only for exports that touch
TCB structures directly, measured before generalising.

## Perf gate

No implementation becomes a default until, on PKS hardware (the
only backend where per-crossing cost is the question):

1. Domain entry/exit and ABI-crossing costs are measured with the
   verification protocol (`verification/specification/spec.md`
   §8): pinned core, median + bootstrap CI, never a single sample.
2. The workloads are the crossing-heavy ones that exist today:
   module datapath callbacks (net TX/RX), BPF program runs, and
   workqueue dispatch in a declared domain — each compared
   confined vs today's cross-domain-only scope on the same build.
3. The decision rule is stated before measuring: confinement
   (tagging/closure, not the slice-1 placement discipline, which
   is already default-on) ships as default only if the datapath
   workloads stay within a pre-agreed regression budget;
   otherwise it ships opt-in per domain (operator-selected at
   load, like `domain=`) and the README claim stays scoped to
   cross-domain.

Until PKS hardware is in the loop, the gate cannot run, and
closure stays gated off (the mechanisms above are landed; the
verdict is not). The `pks_verify` instrument is the first step
of that loop — structured SKIP/PASS/FAIL on real PKS silicon —
and its verdict is outstanding. That is a
hardware-availability statement, not a design objection.

## S6: PCID validation

`smoke_pcid_confined_slots_applied` (structural) and the new
`smoke_pcid_cross_domain_private_va_faults` (the fault itself:
foreign private slot and confined BPF slot loads from inside a
driver clone must #PF not-present) are the validation surface.
Both skip without an active PCID enforcer, which is every runner
available today: QEMU TCG does not implement PCID and the dev
host's KVM masks it. The remaining work is a runner, not code:
any AMD Zen 3+ or pre-SPR Intel machine booting the kernel-test
image with PCIDE exposed closes S6 by executing those two smokes.
Until then the "reviewed and unexercised" disclosure stands.

## S7: aarch64 without MTE — ASID-PT is not a mirror

The planned ASID-PT fallback was described as a conceptual mirror
of PCID. It is not, and the design should stop saying so: on
aarch64 the kernel half lives in TTBR1, shared by every ASID,
while per-domain roots (`memory::per_domain_root`) are TTBR0
roots. Swapping TTBR0 on domain entry confines only lower-half
mappings; module images, domain heaps and all kernel memory are
upper-half and stay reachable. A real ASID-PT backend therefore
requires moving domain-private data into per-domain lower-half
windows (a new VA layout for domain heap + module data, with
module text staying TTBR1 and isolated by sealing as today), or
accepting that non-MTE aarch64 is single-domain.

Decision owed (Daniel): (a) build the lower-half domain windows,
or (b) declare non-MTE aarch64 unsupported for isolation claims.
Until then the honest state is already what the code reports:
boot selects `DomainBackend::Unenforced` without MTE, entry is
bookkeeping only, and no document should claim otherwise. Module
allocations are served there without protection rather than refused
(`memory::domain_heap`), which claims no isolation either way. This
change updates DOMAIN_BACKENDS to say exactly that instead of
"planned".
