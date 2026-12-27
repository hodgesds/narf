# Boundary Discipline + Chatty-Interface Audit (#4165 slices 0/3/4)

Status: **types + NVMe pilot + FRAME-close gate landed; FRAME is
not closed anywhere.** The gate refuses (see below), and that
refusal is the slice-4 verdict until its prerequisites exist.
Slices 1 (module fallback), 2 (per-domain slab), 5 (rollout) and
6 (spec rewrite) are not in this change. Refs #4011, #4165.

## Slice 0: crossing census

Audited against the tree: fast paths are already ring-shaped.
Submission/completion rings are DMA-coherent allocations
(`alloc_coherent`; 225 sites under `drivers/wireless`, 254 under
`drivers/net`, 24 under `drivers/usb`, 15 under `drivers/audio`),
submission is a descriptor write + doorbell, completion is a ring
poll or MSI-X reap, control paths are small structs. Under the
target model the per-item cost is therefore ring access inside a
grant window, **not** a key switch per descriptor — provided (a)
ring pages are granted to the owning domain, and (b) the frame
side copies descriptors in/out instead of dereferencing domain
heap pointers. Neither holds yet: DMA allocations are labelled
`DRIVER_0` across unrelated subsystems (NVMe included), and
built-in dispatch is mostly unscoped (`BUILTIN_DOMAIN_SCOPING.md`).

| Interface | Crossing | Per unit of work | Discipline | Switch/item? |
|---|---|---|---|---|
| wifi | TX submission ring + doorbell | 1 ring write/frame, batched | grant | no |
| wifi | RX refill/completion ring | 1 entry/frame, batched | grant | no |
| wifi | firmware command channel | 1 cmd/control op | copy | no |
| wifi | scan/roam control | 1 struct/control op | copy | no |
| NVMe | SQ entry + doorbell | 1 SQE (64B)/command | copy into ring grant | no |
| NVMe | CQ poll / MSI-X reap | 1 CQE (16B)/command; poll loop must not switch | copy out of ring grant | no |
| NVMe | data buffer (PRP/SGL) | 1 grant/command, revoked at completion | grant | no |
| NVMe | admin passthrough ioctl | 1 struct + 1 data grant/ioctl | copy + grant | no |
| NIC | dedicated per-NIC grant/DMA pool (RX+TX slots) | 1 grant/device lifetime; per packet only slot ownership cycles in-ring | grant | no |
| NIC | RX/TX descriptor rings in pool grant | 1 descriptor/packet, batched | grant | no |
| net | skb-equivalent ownership TX/RX | 1 buffer grant/packet, napi-batched | grant | no |
| net | GRO/GSO buffers | 1 grant/aggregate | grant | no |
| input/USB | interrupt transfer / HID report | 1 small report/transfer | copy | no |
| sound | period DMA buffer | 1 grant/period, long-lived | grant | no |
| sound | period IRQ / position | 1 small struct/period | copy | no |
| KABI | exported symbol call module->frame | 1 crossing/call | forbidden as-is: needs trampoline/ABI window/message passing (`FRAME_CONFINEMENT.md`) | **yes — redesign or exception** |
| GPU | submission / BO mapping | out of scope, debt recorded | forbidden for now | **yes — separate programme** |

The census is also code: `narf_lib::boundary::CHATTY_CROSSINGS`,
with a host test that only the KABI/GPU debt rows may switch per
item. Allocation-site census note: frame-side allocation of
driver-owned objects is the dangerous case; today built-in drivers
allocate from the shared FRAME heap in FRAME context, which is
exactly what slice 2 (per-domain slab) must replace before any
domain can close FRAME. Cross-domain free has no routing today
because there is one heap; it becomes a slice-2 requirement, not
a slice-3 one.

## Slice 3: boundary discipline types

`lib/src/boundary.rs` (`narf_lib::boundary`):

- `TransferDiscipline::{Copy, Grant, SharedRo, Forbidden}` and
  `BoundaryType`: implementing the trait is the classification
  act; a type with no discipline does not cross.
- `CopyIn<T>` / `CopyOut<T>`: value-carrying wrappers, compile-time
  refusal unless `T: Copy`-discipline and `size_of::<T>() <= 256`.
- `GrantWindow`: descriptor (domain, generation, len, rights)
  over the existing scoped DMA/MMIO/shared-window machinery — not
  a second grant system. `validate` fences stale grants after a
  domain restart (generation bump) and wrong-domain presentation;
  grants to FRAME and empty grants are refused at issue.
- `SharedRo<T>`: immutable deref only, no `DerefMut` by
  construction; writable shared structures need an enumerated
  exception, they cannot be expressed here.

Per-NIC dedicated grant/DMA pools (Daniel, 2026-12-16): a
high-performance NIC gets one dedicated pool at probe — RX slots,
TX slots, descriptor rings — keyed/tagged to that NIC's domain
and granted for the device's lifetime (`NicGrantPool` /
`NicPoolSlot` in `narf_lib::boundary`). Per packet there is no
grant/revoke, no key switch and no payload copy: only slot
ownership cycles (device -> domain -> frame stack -> domain ->
device) by ring index inside the pre-granted pages, and the frame
stack holds a slot handle (index + generation), never a domain
heap pointer. Dedicated means one pool / one NIC / one domain —
a pool shared between NICs would put two devices' DMA in one
protection domain. Teardown revokes the whole pool and bumps the
generation, fencing every outstanding slot handle at once. This
is the net/wifi datapath shape; the current `alloc_coherent`
per-buffer allocations labelled `DRIVER_0` are what it replaces.

NVMe pilot (`drivers/nvme/src/imp/boundary.rs`, end-to-end
classification): SQE/CQE/`PassthruResult` = copy, SQ/CQ rings and
data buffers = grant (block domain `DRIVER_1`, generation-fenced),
namespace config = shared-ro, controller state = forbidden.

## Slice 4: FRAME-close mechanism + gate

Mechanism: `pks::enter_domain_only(domain)` /
`DomainPrimitive::enter_domain_only` writes PKRS allowing only
that domain, FRAME key 0 denied. Backends that cannot express
closure refuse with `None`: PCID (FRAME slots shared into every
clone) and MTE (no per-key rights register; FRAME is untagged, so
closure there is TCB tagging + TCF, not a rights flip).
`BuiltinDomainScope::enter_gated(domain, gate)` is the entry
seam: `Disabled`/`Refused`/`BackendCannotClose` enter the
ordinary FRAME+domain scope and return the decision to log;
only `Close` narrows to domain-only.

Gate: `FrameCloseGate { enabled, prerequisites }`. The flag alone
never closes FRAME. Prerequisites, all currently false for
built-in drivers except boundary types on the NVMe pilot:

1. per-domain slab (slice 2) — landed, pages keyed/tagged in the
   slab window where a backend is live, and the past-quota fallback
   to the shared heap is closed (quarantine in the domain's
   module-heap window, charged over the limit); the gate's
   prerequisite bit for it is still not flipped, because closure
   also needs the allocation sites of a closed domain to be the
   ones that actually run scoped;
2. domain-keyed stack — mechanism landed (`kstack::alloc_in_domain`,
   domain-declared stackful tasks, gated entry verifies the
   executing stack's key and refuses otherwise); a domain sets the
   bit only when its dispatch actually runs on such a stack;
3. `FRAME_TCB` tagging + direct-map alias audit — IDT, BSP/AP
   GDT+TSS, guarded trap stacks, BSP GS block, NMI GS table,
   entry-prefix statics (CR4 cache, FRAME PML4), early page tables
   and the PT registry are tagged on every alias when frame
   confinement is on, and gated entry additionally requires that
   tagging to be live-verified (a failed range, BSP or AP, leaves
   the gate refused — a prerequisite record alone cannot close
   FRAME). AP GS heap blocks, capability tables and the remaining
   registries are not tagged, so the record bit stays false;
4. traps survive a closed scope — trap entry saves rights and
   switches to FRAME+TCB plus the interrupted keys before Rust
   (no all-allow relax; syscall/`kernel_switch` install neutral
   FRAME+TCB, IRQ handlers narrow to FRAME+TCB+declared domain),
   the closed value leaves the TCB key read-only for the
   IDT/GDT/TSS reads, and gated entry swaps domain-keyed
   IST/rsp0 trap stacks (plus the `gs:[8]` mirror) into the TSS
   under transition rights before narrowing. What remains is
   execution: IRQ/NMI/#MC and a deliberate fault taken with FRAME
   closed have not been verified on PKS hardware, so the bit
   stays false;
5. built-in fault containment — module trampoline + quarantine
   exist on x86_64 (`modules::fault_guard`); built-in has neither,
   and aarch64 has no trampoline at all;
6. ABI crossings enumerated — KABI surface is hundreds of exports,
   none trampolined;
7. boundary types applied for the domain — NVMe pilot only.

`nvme_frame_close_gate(true)` therefore returns
`Refused { missing_mask: 0b011_1111 }`. That is the honest
slice-4 state: mechanism ready, pilot gated, closure unsafe
until the remaining prerequisites land and the trap path is
verified on PKS hardware. Enabling the flag in production today
would change nothing except log the refusal — by design.

Deliberate-fault fixture:
`smoke_frame_close_deliberate_fault` (nvme/boundary) proves on
live PKS that the FRAME-closed PKRS value goes live and is
restored from a register in a scope that touches no memory, and
that a load a scope denies (another domain's page, FRAME open)
raises #PF on its protection key and recovers the same way; skips
where PKS is inactive. It does not fault with FRAME closed: it
installs the domain-only value that also denies the TCB key, so
the trap would be undeliverable. Faulting under the production
closed shape (TCB read-only, domain trap stacks swapped in) is
the outstanding PKS-hardware verification (prerequisite 4).
`smoke_nvme_boundary_pilot_classification` pins the pilot
classification and the gate refusal mask.

## Calls owed (unchanged from #4165, leans recorded there)

Uniform per-domain pages vs MTE object tagging (lean uniform);
memory-footprint budget after slice-0 numbers; spec narrowing
interim vs slice 6. The no-MTE aarch64 call (lean refuse) is
settled the other way, with x86_64 without PKS: modules load and
get unprotected memory of their own there, because refusing it
isolated nothing (`modules/DESIGN.md` §2). New from this audit: KABI crossing design (gate-page
trampolines vs shared ABI window vs message passing) is on the
critical path for slice 4 for modules, and trap-entry rights
switch is on it for built-ins — sequence those before per-driver
rollout (slice 5).
