# `bpf/` — hardware-domain confinement (design note)

Status: **implemented, with allocator hardening residuals.** Companion to
`spec.md`. PKS/Intel enforcement, AMD PCID (CR3-swap), and aarch64 MTE state
preservation (structural until allocation tags land) are wired (§8, §11).

## 1. Purpose

BPF in NARF is a **software-isolated** extension mechanism: the verifier is the
trust boundary, and a *running* program's safety comes from the verifier plus an
interpreter that never dereferences a program-supplied address (`spec.md` §4,
`interp.rs:613`). This note asks a different question: **can we put a second,
hardware-enforced fence around the BPF runtime** — the same PKS/MTE domain fence
the framekernel already puts around drivers — so that a verifier escape is
contained instead of catastrophic?

The framekernel already commits to belt-and-braces: *"Every kernel-side data
access is covered by both a capability check and a domain tag — defence in
depth, not a single-point-of-failure"* (`security-model/`). BPF is the one
Ring-0 subsystem that runs **attacker-authored code**, and today it is the one
subsystem with **no domain tag at all**. This note closes that gap.

The organizing claim: **the verifier is BPF's software isolation; a PKS domain
is the hardware isolation that backs it up.** They are peers, not alternatives.

## 2. Background: two facts that make this cheap

### 2.1 BPF barely uses address-space visibility

Unlike Linux BPF, NARF BPF has no arbitrary-address `bpf_probe_read`. A program
reaches memory by exactly five paths; the added XDP path is a synchronous,
read-only borrow whose exact extent is supplied by the classifier:

| Path | Mechanism | Real cross-domain deref? |
|---|---|---|
| ctx tuple | copied in by value; synthetic `CTX_REGION` (`interp.rs:94`) | no |
| kfunc call | typed scalars/handles; the shim runs in kernel context | no |
| map value | pointer into that map's own value bytes | its own bytes only |
| arena | bounds-checked deref of the program's own frames (`interp.rs:649`) | its own frames only |
| XDP packet | same-key `data`/`data_end` proof plus live slice bound | read-only RX bytes only |

The verifier rejects raw object deref outright (`OpaqueDeref`,
`verifier/src/fixpoint.rs:931` — no BTF, so no offset is provably in-bounds),
and a wild pointer in the interpreter **traps, never faults**
(`smoke_bpf_interp_wild_load_traps_not_faults`). The kfunc surface is four typed
functions, deliberately: *"the closed, audited list is the safety property"*
(`kfuncs.rs:3`).

The XDP borrow is entered only for RX storage reachable from FRAME/BPF under the
active PKS mask; it does not make driver state reachable. A future driver that
tags its DMA buffers into a private driver domain must stage the received bytes
into FRAME/BPF memory or add a Frame-mediated read before calling `run_xdp` — it
must not widen the BPF domain mask. On current paths, an accidental private tag
fails closed as a PK fault rather than bypassing confinement.

**Consequence.** The broad "visibility into an address space" that confinement
removes is still Linux's tracing model (kprobe + arbitrary-address
`probe_read`). XDP adds one exact, read-only region, not ambient kernel memory.

### 2.2 The domain fence is already live (on Intel)

PKS is wired end-to-end and **tested**: `smoke_pks_enforces_deny_all`
(`memory/src/tests.rs`) maps a page with a pkey, sets that domain to `DENY_ALL`,
and observes the write `#PF` with the PK-fault signature. The primitives:

- A domain is a **4-bit protection key** in PTE bits 59–62, set at map time via
  `PtFlags::pk(domain)` (`memory/src/x86_64/paging.rs`).
- Access rights live in the **`IA32_PKRS` MSR**, 2 bits/domain (access-disable,
  write-disable); `arch/src/x86_64/pks.rs` reads/writes it (`save`, `restore`,
  `set_rights`, `enter_domain`, `exit_domain`).
- Entering a domain is **one `WRMSR`** (~tens of cycles, no TLB flush).
- **Domain 0 (FRAME) is readable from every domain** — kernel text, cap table,
  and the direct map stay reachable, which is what lets a kfunc shim still work.

Two nuances that make PKS the *right* primitive here:

1. **PKS gates data loads/stores, not instruction fetch.** So JIT text
   executability stays governed by W^X (`memory/src/bpf_text.rs`), and the pkey
   restricts precisely the escape surface we care about — a rogue load/store
   reaching the cap table or kernel heap.
2. It is per-page, in the *shared* page tables, so no CR3 switch and no
   per-domain PML4 is needed (that is the AMD-PCID story, §7).

The runtime now enters `DomainId::BPF`; on PKS the dedicated per-CPU atomic
stack, the arena window (slot 275), the JIT text window (slot 273), map
storage (slot 281) and sleepable heap stacks are tagged with that key,
direct-map aliases included. The property is containment from other private
subsystem domains, plus BPF-private memory that foreign domain scopes — and
neutral FRAME state — cannot reach except through scoped accessors.

## 3. Threat model

- **In scope.** A verifier bug (a program that passes verification but performs
  an out-of-bounds or type-confused load/store) or a JIT-lowering bug. Today
  either is an arbitrary Ring-0 read/write. Goal: reduce its blast radius to the
  two domains the fence leaves open — **FRAME** (shared kernel infrastructure)
  and **`DOMAIN_BPF`** — so a store into any *other* subsystem's domain (the
  capability table in `CAPS`, the scheduler in `SCHED`, the driver domains)
  takes a protection-key `#PF`. A subsystem's state is protected exactly insofar
  as it lives in its own domain rather than in FRAME; the fence denies those
  domains, and that protection strengthens as subsystem memory-tagging lands.
- **Out of scope.** A bug in the *Frame* itself (kfunc shims, the run_atomic
  bracket, the domain manager). These are TCB and confinement cannot fence the
  fence. This is the same trust boundary drivers already sit behind.
- **Not a goal.** Confidentiality against a correct, verified program. A
  verified program is already confined by construction; the domain is insurance
  against the verifier being wrong.

## 4. Design

### 4.1 `DOMAIN_BPF` and the FRAME-stays-writable model

`DOMAIN_BPF` is a dedicated domain id (as built: `DomainId::BPF = 14`, taking the
former `DRIVER_5` slot — the 16-key budget was full).

**FRAME (domain 0) stays read-*write* during confinement, not read-only.** A
read-only FRAME was the first design and is wrong: the interpreter runs Rust in
domain 0 and writes its own call stack, the kfunc shims write kernel state, and
the `#PF` handler writes its stack — under a read-only FRAME the first of those
faults, and the fault handler faults trying to handle it, cascading to a triple
fault. So the fence is the framekernel's ordinary `enter_domain(FRAME, BPF)`:
allow FRAME + BPF, deny the other fourteen domains.

A consequence worth stating plainly: because FRAME stays writable, confinement
does **not** protect FRAME/domain-0 memory (the general kernel heap) from a wild
store — only the memory that other subsystems have tagged into *their own*
domains. That is the correct framekernel shape (protection is per-domain, not
per-privilege), and it means:

- BPF-private memory is tagged `DomainId::BPF` on PKS: atomic per-CPU
  stack pages, arena window leaves (slot 275), JIT text leaves (slot 273,
  preserved across the seal), map storage (slot 281, §5) and sleepable
  heap stacks. Direct-map aliases carry the same key
  (`pageattr::set_pages_protection_key`, batched per populate range /
  pack / extent, one all-CPU flush per 256-page chunk; cleared before
  frame reuse, leaked on clear failure), so no FRAME-keyed alias exists.
  A live arena user mapping does not block alias tagging: the user leaf
  is a separate mapping and supervisor keys do not apply to it. Arena
  granules carry a per-arena MTE tag on aarch64 and map storage the BPF
  domain tag; text and the per-CPU stack stay untagged there (fetch is
  not tag-checked, and the JIT addresses the stack untagged). PK bits
  are written into leaves unconditionally — inert until `CR4.PKS` is
  set — so pages mapped before PKS goes live need no re-keying.
- The isolation the fence buys is BPF-from-every-other-subsystem-domain,
  and BPF-private memory from every other scope: neutral FRAME state
  denies the BPF key, so FRAME-side consumers copy through scoped
  accessors (§5).

### 4.2 Atomic and sleepable enter/exit seams

`BpfProg::run_atomic` (`prog.rs`) is the atomic seam. Its `Confined` guard is
`!Send` and holds the scheduler's nestable preemption guard, so a saved
hardware-rights snapshot cannot migrate. Shape:

```
run_atomic(ctx, n):
    saved = pks::save()                       // one RDMSR
    pks::enter_domain(FRAME, DOMAIN_BPF)      // one WRMSR: allow 0 + BPF, deny rest
    outcome = <interpret or call JIT entry>
    pks::restore(saved)                       // one WRMSR
    return outcome
```

Sleepable execution uses `domain::run_sleepable`: it constructs a fresh guard
around each `Future::poll` and drops it before propagating `Pending`. A parked
program therefore leaves the CPU neutral, and its next poll safely re-enters on
the CPU to which the scheduler assigns it.

A kfunc that legitimately needs broader reach does **not** widen the program's
pkey; it is a call into FRAME-visible kernel code that already runs with full
rights. That is the framekernel pattern: cross-domain reach is a *mediated,
audited call*, never ambient access. If observability BPF ever lands, its
`probe_read` is exactly this — a Frame shim that reads with FRAME visibility and
copies into the program's (BPF-pkey) buffer.

### 4.3 Cost

Three MSR writes per program run (~tens of cycles each, no TLB effect), added to
a path that already does frame acquisition and an IRQ-mask bracket. Negligible
against a program run; measured, not assumed, before it lands.

## 5. The maps tension (the one real wrinkle)

Maps are a shared surface: userspace drives them through the element syscalls,
and native readers may consume them. **Decision: Frame-mediated copy, not a
shared-read key.** There is no free key to spend (the 16-key budget is full,
and a key every scope may read is ambient access by another name), and every
native consumer already reaches a map through a copy-based accessor
(`BpfMapOps`, `devmap_lookup`, `consume_one`, …) — none borrows a pointer
into the value bytes, and no driver-domain consumer exists. So map storage
for every kind (array/hash/percpu, ringbuf, sockmap/sockhash, perf array,
stack trace, devmap, cpumap, xskmap) lives BPF-keyed in the map-store
window (slot 281, confined to FRAME+BPF under PCID, guard page per extent,
alias-complete), and each accessor opens the BPF scope for the copy
(`bpf/src/storage.rs::enter_storage`, a no-op on the program path). Caller
buffers must be FRAME/BPF-reachable, which the syscall staging buffers and
program stack/ctx already are; a future driver-domain consumer stages
through FRAME memory. The ring buffer's frames are mapped into the window
the same way; its userspace `mmap` alias is a separate user leaf.

Heap memory allocated while the domain is open is shared, never the BPF
domain's own. `domain::enter` and `storage::enter_storage` open a
shared-allocation window: what a kfunc hands to the kernel (a socket's queue,
a reference, a timer) and what a storage copy goes into outlive the scope and
are read under other rights. The domain keeps its own bytes only in the
windows of `narf_memory` (map store, arena, text, stacks), which name their
owner themselves.

A program cannot reach the private heap of a driver's domain either. A packet
in such memory is run on a shared copy, and what the program wrote goes back
(`BpfProg::run_xdp_meta`, `BpfProg::run_xdp_buff`); a packet in a device page
or shared memory is run in place.

## 6. Answering the visibility question directly

The two BPF roles split cleanly on address-space visibility:

- **Policy / struct_ops** (idle governor, sched, congestion, io-sched, pager —
  the `CapKind`s `structops.rs` already enumerates). These take everything by
  typed value through the ctx tuple and return a scalar. They need **zero**
  address-space visibility, so confinement costs them nothing. This is the
  bulk of what NARF BPF is *for*.
- **Observability** (Linux tracing + `probe_read`). This is the role that would
  lose visibility — and NARF does not have it. If it is ever added, the correct
  framekernel shape is a Frame-mediated `probe_read` kfunc (§4.2, fully
  specified in §7), which is strictly better than ambient reads:
  capability-checked and auditable.

So the loss the confinement implies is real but narrow, and it lands entirely on
a use case NARF has deliberately not built.

## 7. Program tiers, tracing reads, and BTF

Two ways to give tracing the visibility that policy/struct_ops does not need
were considered. This section records the resolution, because the tempting
version is unsound in a way worth pinning before anyone builds it.

### 7.1 Rejected: two program-trust tiers

A "global (unconfined) tracing type" beside a "frame-confined struct_ops type"
was considered and **rejected**. It is structurally Linux's privileged /
unprivileged split — which `spec.md` §4.10 kills ("there is no unprivileged mode
and no second set of limits") and §1 lists out of scope *permanently*. Worse, it
places the tier running the most attacker-authored code (tracing) in the
*least*-isolated placement, reintroducing the exact "verifier escape = full
Ring-0 primitive" defect this note exists to close.

### 7.2 The tier is a kfunc capability, not a domain

All BPF runs in the one `DOMAIN_BPF`. "Tracing" vs "policy" is **which kfuncs a
program may call**: a tracing program is granted the capability that admits
`narf_probe_read`; a struct_ops program is not. A visibility difference expressed
as an allow-list entry, not a trust or address-space difference — matching how
NARF already gates everything (capabilities + the closed, audited kfunc list).
One confinement model, one trust tier.

### 7.3 Reads are mediated, and only off trusted pointers

There is a confinement asymmetry to state plainly: FRAME (domain 0) stays fully
**read-write** during confinement (§4.1) — the interpreter's stack, the kfunc
shims, and the `#PF` handler all need it. So the fence stops escaped *reads and
writes* into *other subsystems'* domains, but neither a read nor a write into
FRAME/domain-0 memory itself. A read of core-kernel state (the info-leak class)
is therefore closed by *mediation plus the verifier*, not by the domain tag.
Concretely:

- `narf_probe_read(dst, len, src: TraceSource, offset)` runs its mediated copy
  in the FRAME shim (full visibility) into a verifier-bounded program buffer.
  `TraceSource` is a wildcard only at the kfunc signature: the program carries
  one concrete Rust-native object schema, and both the verifier and live wrapper
  require an exact declared `(offset, len)`. The shim holds the visibility; the
  program never does, so a verifier escape in a tracing program stays contained.
- The source **must be a verifier-tracked pointer** (`Trusted`/`Owned`/`Object`)
  obtained from ctx or an acquiring kfunc — never a raw scalar. This is enforced
  *for free* by the existing kfunc argument typing (`ArgDesc`), which already
  rejects a scalar where a pointer class is required, rejects direct `Object`
  deref (`OpaqueDeref`, `verifier/src/fixpoint.rs:931`), and kills a dead-
  validity handle at an await point (`spec.md` §4.4). This closes *"read
  arbitrary address."*
- The shim **clamps** `offset + len` against the pointer's size, closing *"read
  past the object"* — a runtime bound a verifier bug cannot bypass. An opaque
  `Object` of unknown size cannot be clamped; that is precisely the case that
  needs a size-carrying descriptor (§7.4).

### 7.4 On BTF: not needed; typed access is a Rust-native extension

NARF was built to *not* need BTF, so "implement BTF first" would mostly mean
building a second, parallel type system beside the one already in use. BTF's jobs
map onto NARF as:

- **kfunc argument typing** and **struct_ops matching** — already done
  Rust-natively (`BpfType`, `kfunc!`, `struct_ops!`/`StructOpsDesc`); Linux's
  BTF `btf_id` matching has no analogue here because the descriptor comes from
  the Rust signature;
- **CO-RE relocation** — out of scope (`spec.md` §1, a userspace concern);
- **typed ctx/object field access** — the *only* open job, and it is served by
  extending the existing Rust-native descriptors (`BpfType`, the `Object` class),
  not by importing Linux BTF. Importing BTF would duplicate the kfunc/struct_ops
  type machinery for the overlap and drag in the rejected CO-RE.

Sequencing, with the security reason for it: mediated `narf_probe_read` (bytes
off a schema-tracked handle, §7.3) **precedes** typed direct access. Both have
now landed. A direct `BPF_LDX` load through a schema-tracked trace pointer is
admitted only when the verifier proves the base is a `TraceObject` pointer at
offset zero and the `(offset, size)` names one exact declared field of its
schema — the same field-existence check `narf_probe_read` performs, moved to
verification time (`verifier/src/fixpoint.rs`'s `typed_field_load`). A load that
is not so proven is rejected (`VerifyError::TypedFieldMismatch`), never lowered
to a raw dereference.

Direct access would put *all* read-safety in the verifier — a single point of
failure a verifier bug defeats, and (per §7.3) confinement does not catch a
domain-0 read — so it keeps the mediated path's defense-in-depth rather than
trading it away. The base register holds the *tracing wrapper*, not the object,
so the field lives one indirection past it; the certified load is therefore not
a bare host dereference. It is deliberately **not** recorded as a
`BareAccessSite`, so the JIT's pointer-base gate refuses the program and it runs
interpreted, where the interpreter reads the field through the live
`TypedProbeRef` and `copy_field` repeats the field and whole-object bound checks
at runtime. So a verifier bug that mis-admitted a field still cannot widen the
read past the object. Typed direct access is the speed / ergonomics play;
mediation is the defense-in-depth play, and the direct path keeps the latter's
runtime recheck rather than discarding it — which is why it wins on the "a
verifier bug is a primitive" priority this whole note is organized around.

## 8. Scope / non-goals

- **PKS / Intel SPR+**: enforcement is live (per-page pkeys, one `WRMSR`).
- **AMD PCID: wired.** PCID isolates spatially via per-domain PML4s, not per-page
  pkeys, so "BPF in a domain" there is a `CR3` switch on entry (~50–100 cyc) into
  the BPF domain's PML4. `run_atomic` now takes that switch (validated under KVM,
  boot reports `domain enforcer: pcid`); the BPF PML4 is a bootstrap byte-clone,
  so BPF's own kernel-VA regions stay mapped while its private VA range is its
  own. The confinement *policy* (§3) is identical; only the mechanism differs.
  Strength grows as subsystems move state into their private domains.
- **aarch64 MTE: wired, structural.** `enter_domain`/`exit_domain` do a
  `SCTLR_EL1`/`GCR_EL1` save that `run_atomic` now takes; real tag-fault
  enforcement is a Stage-3 allocator task (`arch/src/aarch64/mte.rs`).
- Not changing the verifier, the kfunc surface, or the map ABI. This is a
  containment layer *under* them.

## 9. First milestone

The BPF idle governor is the ideal first consumer *because* it is pure policy
(§6): `power::IdleGovernor::select_idle_state` takes `latency_budget_us` /
`predicted_idle_us` by value and returns a `CStateIdx` — no visibility needed.
It is also the reference struct_ops consumer the `struct_ops!` macro was written
for (`structops.rs` `#[commit(...)]` → `power::install_idle_governor`,
`power/src/lib.rs:779`).

Milestone: a BPF program installed as the idle governor via struct_ops, whose
`run_atomic` is the first call site to enter `DOMAIN_BPF`, plus a **negative
test** proving a deliberately-wild store from that program faults into the PKS
handler (PK-fault signature) instead of reaching FRAME memory — the hardware
analogue of `smoke_bpf_interp_wild_load_traps_not_faults`, and the proof that
the fence is load-bearing.

## 10. Open questions

1. **One BPF domain or per-program?** One `DOMAIN_BPF` contains escapes to "the
   BPF world" (all maps/arenas of all programs). Per-program pkeys would contain
   a program to *its own* memory but exhaust the 16-domain budget fast and
   collide with driver domains. Start with one; revisit if BPF programs need
   isolation from *each other*.
2. **JIT text writable-alias tagging** — resolved: pack aliases are
   BPF-keyed at creation and writes route through the poke window from
   then on (§4.1).
3. **Measure the three-MSR cost** against `run_atomic` on a hot struct_ops path
   (the idle governor fires from the scheduler idle loop) before committing.
4. **Cross-domain map sharing** (§5) — resolved: Frame-mediated copy.

## 11. As built

The struct_ops consumer and the confinement fence have both landed on PKS.

- **Domain.** `DomainId::BPF = 14` (`lib/src/id.rs`), taking the former
  `DRIVER_5` slot; the dedicated-driver pool is now `DRIVER_0..=DRIVER_4` (cap 5).
- **Fence.** `bpf/src/domain.rs`: `enter() -> Confined` enters the BPF domain
  through the unified `Pks::enter_domain(FRAME, BPF)` on x86_64 and
  `Mte::enter_domain(FRAME, BPF)` on aarch64, restoring on `Drop`.
  `BpfProg::run_atomic` holds the guard across the whole run, so **both** the
  interpreter and the JIT path are confined — feasible precisely because FRAME
  stays rw (§4.1). The x86_64 seam drives **PKS** on Intel SPR+ and **PCID** on
  AMD / pre-SPR (a `CR3` swap into the BPF domain's PML4, a bootstrap byte-clone
  so every BPF kernel-VA region stays mapped); the aarch64 seam drives **MTE** as
  a structural `SCTLR_EL1`/`GCR_EL1` save (real tag-fault enforcement pairs with
  the Stage-3 MTE-tag-aware allocator). Validated under KVM: the boot reports
  `domain enforcer: pcid` and the full bpf suite runs green with every
  `run_atomic` behind a real CR3 swap into the BPF PML4.
- **Arena/text/map/stack keying.** Arena, text, map-store and stack
  leaves carry `DomainId::BPF` on PKS, written unconditionally (inert
  until `CR4.PKS`), direct-map aliases keyed the same way, sleepable
  heap stacks allocated from the map store. Neutral FRAME state denies
  the BPF key; syscall, populate, load and introspection paths copy
  through scoped accessors (`jited_bytes` is copy-out). PKS does not
  gate instruction fetch, so text executability is still W^X/seal.
- **Fault containment.** Both JIT backends anchor the entry stack for every
  program (`r10` / `x26`, preserved across kfunc calls) and emit a fault
  epilogue; `jit_glue` registers exact prologue entries (stage epilogues
  undo exactly the stack movement before the faulting save/store), exact
  arena sites, and an abort range covering body and epilogues up to the
  fault epilogue itself. An enforcement fault in the interpreter or a
  kfunc shim is contained by the domain-fault trampoline
  (`domain::run_guarded`, armed around interp drive, native invoke and
  each sleepable poll; the `Confined` guard stays outside so its drop
  still runs). All of these stop the program as `Trap::DomainFault`
  instead of panicking; a fault inside the fault epilogue itself stays
  fatal rather than looping.
- **Proof.** `smoke_bpf_domain_confines_cross_domain_writes` (`bpf`, x86_64):
  under `crate::domain::enter()`, a store into a `SCHED`-tagged page takes a
  PK-`#PF` (vector 14, error-code bit 5) while a store into a `BPF`-tagged page
  succeeds — the fence is load-bearing. Runs under QEMU (PKS exposed), skips
  where PKS is absent.
- **Typed tracing mediation.** `TypedProbe` schemas feed the verifier's
  `ObjectDesc`; a distinct `TraceObject` provenance prevents ordinary kernel
  object pointers from satisfying `narf_probe_read`, which admits only exact
  declared fields and whose live `TypedProbeRef` repeats the check. Kfuncs
  cannot return `TraceObject`. Typed programs are atomic-only and cannot use
  either public raw-context execution entry point. Direct object loads remain
  opaque.

Deferred from here: kfunc-shim behaviour is already correct (shims run in FRAME,
which stays rw), so the "no-kfunc only" restriction §7 anticipated proved
unnecessary. The AMD PCID and aarch64 MTE backends are now wired (the x86_64 seam
dispatches PKS/PCID; the aarch64 seam does a structural MTE save). Remaining:
subsystem memory-tagging (which turns the fence from "isolates BPF from other
domains" into "protects the cap table", once `capabilities/` tags its table into
`CAPS`) and — for MTE — the Stage-3 tag-aware allocator that upgrades the
structural save into real tag-fault enforcement. PKS verification: the
BPF-specific fixture (`smoke_bpf_pks_verify_*`, TCG-runnable, skips without
PKS/MTE) proves leaf+alias keys and contained foreign-scope/interp faults;
the generic opt-in instrument is separate, and the silicon run is the
operator's.
