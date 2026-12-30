# Boundary Discipline + Chatty-Interface Audit (#4165 slices 0/3/4)

Status: **FRAME closes for the pilot dispatch.** One bounded
work unit at a time runs FRAME-closed on PKS (domain stack +
slab grant, copy types, enumerated crossings, contained
faults); PCID/MTE refuse explicitly. Full-driver dispatch does
not run closed — controller/queue state is `Forbidden` and
crosses only through the enumerated set. Refs #4011, #4165.
Slice 5 (rollout) is partial beyond the pilot: net, wireless
watchdog, LED and CAN timer work are domain-scoped, as are block
kblockd works, audio/input service tasks (including the
Berlin/SMBus stackful pumps), the hwrng feeder, GPU IRQ bottom
halves / fence routers / idle+TDR/power tasks, declared hard-IRQ
handlers and the per-instance driver-ioctl seam
(`BUILTIN_DOMAIN_SCOPING.md`); ACPI AML evaluation and the
thermal monitor (unscoped by design — no assigned key, escaping
allocations), GPU client/presenter tasks, shutdown-reaching
thermal tasks and the remaining stackful input pumps are not.
Slice 6 (spec rewrite) has not happened; the README claim is
unchanged at Daniel's direction.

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
heap pointers. DMA labels name the owning subsystem (NVMe
DRIVER_1, GPU DRIVER_2, audio/bluetooth/input DRIVER_3, CCP
DRIVER_4); ring pages are granted to the owning domain on the
pilot path, labelling of the remaining DMA allocations is
tracked in `BUILTIN_DOMAIN_SCOPING.md`, and some built-in
dispatch is still unscoped (same census).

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
| KABI | exported symbol call module->frame | 1 crossing/call | enumerated crossing: widening guard at export entry, re-narrow on return; the export allocates shared memory, and names the caller's domain for what it hands to the module | yes, by design (the crossing) |
| GPU | submission / BO mapping | 1 submission | forbidden (`GpuSubmissionState`): a GPU domain closes only behind a submission design replacing this crossing | yes — recorded refusal |

The census is also code: `narf_lib::boundary::CHATTY_CROSSINGS`,
with a host test that only the KABI/GPU rows may switch per
item. Allocation-site census note: frame-side allocation of
driver-owned objects is the dangerous case. Slice 2 has since
landed (per-domain slab, on by default): an allocation inside a
scoped domain with its own slab is served from that domain's
pages, cross-domain frees route by owner through a deferred
ring, and past a driver domain's quota the global allocator
quarantines the allocation in the domain's module-heap window
(charged over the limit, counted in `quarantine_fallbacks`) —
there is no shared-heap fallback. The pages are keyed/tagged in
the slab window where a backend is live, but unscoped built-in
dispatch still allocates in FRAME context and the gate's
per-domain-slab prerequisite bit is still not flipped — so this
still does not let any domain close FRAME.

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
Boundary types cover the other audited families in
`narf_lib::boundary` (`NetDescriptor`, `WifiCommand`,
`InputReport`, `SoundPeriod`, `BlockRequest`, `UsbTransfer` =
copy; `SharedDeviceConfig` = shared-ro; `GpuSubmissionState` =
forbidden).

## Slice 4: FRAME-close mechanism, gate and pilot dispatch

Mechanism: `pks::enter_domain_only(domain)` /
`DomainPrimitive::enter_domain_only` writes PKRS allowing only
that domain plus read-only TCB, FRAME key 0 denied. Backends
that cannot express closure refuse explicitly: PCID (FRAME
slots shared into every clone) and MTE (no per-key rights
register; FRAME untagged) return `BackendCannotClose` at
dispatch and the unit runs in the ordinary scope, reported —
never a silent FRAME-open scope claiming closure.

Pilot dispatch (`scheduler/src/frame_close.rs`,
`dispatch_pilot_completion` in the NVMe pilot): synchronous,
frame-context, one bounded unit at a time.

- Fresh domain-keyed stack (`run_on_domain_stack`; the fresh
  context is seeded with FRAME+TCB+domain transition rights so
  the trampoline's first push survives the neutralising
  `kernel_switch`), domain slab grant allocated before
  narrowing and freed after widening.
- Gated entry verifies the executing stack's key and the live
  trap-table tagging, swaps domain-keyed IST/rsp0 trap stacks
  (plus the `gs:[8]` mirror) under transition rights.
  `run_closed` then narrows around the unit alone. Trap
  tables include the AP GS blocks: each AP's block is on a
  dedicated page tagged `FRAME_TCB` at bring-up; a heap
  fallback or tagging failure clears live verification.
- Structures the closed unit never touches (capability tables,
  registries) stay FRAME-keyed and are denied in the closed
  scope; tagging them TCB would make them read-only-readable
  to the domain. Crossings that need them widen first. The
  dynamic cap/registry arena is sibling PR #5565's surface;
  the pilot does not depend on it because no closed code path
  touches those structures.
- ABI crossings are the enumerated `AbiCrossing` set in
  `narf_lib::boundary`, each enforced at its site (KABI guard,
  workqueue per-poll scope, IRQ handler scope, trap/syscall/
  switch entry, callback return, pilot dispatch/completion,
  fault recovery) and counted at runtime.
- Built-in fault containment: the fault guard arms before
  narrowing, its recovery slot lives in the domain grant, and
  the recovery label widens PKRS before any FRAME memory is
  touched. A contained fault quarantines the domain, bumps its
  grant generation, and later dispatches refuse until reset.
- Verification (`docs/FRAME_CLOSE_VERIFICATION.md`): opt-in
  `frame_close_verify` fixture injects IRQ + self-NMI inside
  the closed scope, asserts the #MC IST slot domain-keyed
  under the swap, and contains a deliberate fault. It runs in
  CI under QEMU TCG and is the instrument for the PKS-silicon
  run; the silicon run itself is the operator's.

Gate: `FrameCloseGate { enabled, prerequisites }`; the pilot
record is `FrameClosePrerequisites::ALL`. A flag alone, a
record alone, or an unverified trap table never closes FRAME.

## Calls owed

Uniform per-domain pages vs MTE object tagging (lean uniform,
and slice 2 shipped uniform pages); memory-footprint budget
after slice-0 numbers; spec narrowing interim vs slice 6 (the
README claim stays as-is at Daniel's direction until then).
The no-MTE aarch64 call (lean refuse) is settled the other way,
with x86_64 without PKS: modules load and get unprotected
memory of their own there, because refusing it isolated nothing
(`modules/DESIGN.md` §2). KABI crossing design (gate-page
trampolines vs shared ABI window vs message passing) is on the
critical path for slice 4 for modules (the in-Rust widening
guard is landed; gate-page vs ABI-window is still the call for
anything it cannot cover); for built-ins the blockers are the
remaining TCB tagging (GS block, page/capability tables,
registries), PKS-hardware verification of the closed trap path,
per-domain dispatch actually running on domain stacks, and
built-in fault containment. Slice-5 rollout has proceeded
without waiting for closure (`BUILTIN_DOMAIN_SCOPING.md` is the
census; AML/thermal, GPU client/presenter and the remaining
stackful input pumps are the named unscoped remainder).
