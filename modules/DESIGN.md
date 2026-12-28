# NARF loadable kernel modules — design

NARF historically shipped every driver in-tree. As of Wave 20 the
kernel supports runtime-loadable modules so:

  * Out-of-tree drivers can be developed without rebuilding the
    kernel.
  * Optional features (vendor blobs, experimental subsystems, debug
    tools) load on demand.
  * `rmmod` returns the module's memory and revokes its symbol
    exports cleanly.

The implementation lives in `narf-modules/`. This document explains
the architecture choices.

## What works, and what does not

Working end to end: parse, manifest, layout, mapping into an executable
module VA window with per-region W^X, in-place relocation (with aarch64
veneers), symbol resolution against a real KSYMTAB, link-time provider
pinning, init/exit, `/proc/modules`, `/sys/module/<name>/`, and the
three syscalls. A module device takes part in system sleep and shutdown
through `narf_register_device_pm` (`module_pm.rs`): one C callback per
device, adapted to the kernel's async system-PM registry and its shutdown
hooks, polled during suspend/resume because a module's futures never cross
the KABI.

Known gaps, each expanded where it belongs below:

  * **Driver domains isolate modules from each other, not from kernel
    core.** x86_64 enforces image/data placement through PKS or PCID;
    MTE-capable aarch64 enforces tagged module allocations but cannot tag the
    PC-relative executable image. See §2.
  * ~~**A task preempted inside module code can resume on unmapped
    text.**~~ Closed: unload starts only from Live with no call in flight.
    See §6.

The QEMU harness stages a rustc-built reference `.ko`; an in-kernel smoke
loads it, executes its real relocated init/exit code, checks its
`target_domain`, and unloads it. Authentication is fail-closed
Ed25519-over-BLAKE3 with build-time public-key provisioning; unsigned images
require the explicit developer/CI feature.

## Where NARF deviates from Linux

The Linux `.ko` mechanism (in `kernel/module/*.c`) is the closest
prior art. NARF borrows the overall pipeline — parse, relocate,
resolve symbols, call init — but diverges on three load-bearing
points where Linux's choices don't fit the framekernel.

### 1. Cap-typed exports

Linux's `EXPORT_SYMBOL` family has one bit of authorization
(`GPL` / non-GPL). NARF gives each exported symbol an optional
`required_cap`. When the relocator resolves an undefined reference
to a cap-gated export, it checks the module's manifest for a
matching `required_caps=` entry — kind *and* a right satisfying the
export's required right under the capabilities subset lattice
(`Read` ⊂ `Write`/`Invoke`/`Grant`, so `X:Read` never resolves a
write export); if absent, load fails with `-EINVAL` and a diagnostic
identifying both the symbol and the missing cap. The only ungated
exports are the reviewed ambient set (`AMBIENT_EXPORTS` in
`kabi.rs`: clock/CPU reads, own module parameters, console, heap
pair), pinned by a smoke so a new ungated export is a deliberate
decision. Registration exports (`narf_register_*_driver`) are
cap-gated like the datapath and refuse owner-0 attribution, which
unload would never sweep. A module-owned export may not shadow an
existing kernel/other-module export, and a relocation against an
imported symbol accepts only the canonical addend for its type
(`-4` x86_64 PC-relative, else `0`) — `export + offset` is not a
reference the gate authorised (#4018).

This pushes cap enforcement to *link time* instead of first call.
A buggy out-of-tree driver can't accidentally invoke a privileged
API path because the kernel refuses to wire the pointer in.

Loadable accelerators use the PCI and DMA exports plus the
accelerator callbacks in `accel/specification/spec.md` §3.5. Their
device token identifies the existing PCI claim. The kernel keeps
the compute capability and DMA pins in the registry adapter, while
the module polls its DMA and MMIO state over the PCI task-context
call gate. Device-context retirement withdraws the adapter and
blocks DMA before releasing outstanding job buffers.

Crypto offload modules register algorithms and entropy sources
through the exports in `kabi_crypto.rs` gated on `HwCrypto` with Write
(`narf_crypto_register_alg`, `narf_crypto_alg_state`,
`narf_crypto_unregister_alg`, `narf_hwrng_register`,
`narf_hwrng_unregister`): a plain-data `AlgDesc` (ABI version 1: hash,
skcipher, AEAD), `AlgDescV2` (version 2: adds kpp, akcipher and the
`FLAG_NEED_FALLBACK` fallback to the best CPU implementation) or
`AlgDescV3` (version 3: sig and kem, with the object sizes the
kernel bounds every request and reply by, and a verify-only flag
for signature engines that cannot sign) or a name and quality, plus
one C-ABI callback each. Key-agreement inputs are validated on the
kernel side before a module sees them, as are signature and KEM
object sizes, and every
request buffer, which carries the key, is zeroized after the call.
The kernel never calls a module from
inside one of that module's own export calls, so a registered
algorithm's self-test runs later from a kernel task, once the module
is Live; the module polls `narf_crypto_alg_state` for the outcome.
Unregistering or unloading removes both kinds and fails transforms
still held with `NotFound` rather than calling freed module text.
The plain data of these ABIs (versions, descriptor and request layouts,
ops, callback signatures) is in `kabi_crypto_abi.rs` and
`kabi_dmaengine_abi.rs`, shared source a module compiles with
`#[path]`, as the sound and control-channel ABIs are; the AMD CCP
module (`drivers/crypto/ccp`) is the in-tree user of both.

DMA engine memcpy devices (`kabi_dmaengine.rs`, gated on `DmaBuffer`
with Write: `narf_dmaengine_register_memcpy`,
`narf_dmaengine_unregister`) let a module offer a copy engine to DMA
engine clients, as Linux's CCP does through `ccp-dmaengine.c`. A
registration names one of the module's live PCI device tokens, a
device name, a channel count and a segment limit, plus one C-ABI
callback `(cookie, ch, dst, src, len) -> i32` that the kernel's
`Provider` runs synchronously for each descriptor, with the channel
lock held, through the module call gate. Transfers fail rather than
enter module text once the module is going away or the device context
is retired; unregistering, device retirement and unload unregister the
DMA device, so held channels fail with `Gone`.

The newest cap-gated family is `PlatformDriver` (`CapKind::PlatformDriver`,
`0x008B`), added for ACPI platform drivers as loadable modules
(tracker #2448): `narf_register_acpi_driver` / `narf_unregister_acpi_driver`,
`narf_aml_evaluate_method`, `narf_acpi_find_devices_by_hid`,
`narf_acpi_register_notify_handler` / `narf_acpi_unregister_notify_handler`,
`narf_led_register` / `narf_led_unregister`, `narf_led_register_multicolor`,
`narf_led_register_trigger` / `narf_led_unregister_trigger`,
`narf_led_fw_count` / `narf_led_fw_describe` / `narf_led_fw_claim` /
`narf_led_fw_release` / `narf_led_fw_drive` (the firmware GPIO/PWM LED
table the loadable `leds-gpio` / `leds-pwm` drive), plus
`narf_led_audio_mic_muted` (cap-gated `PlatformDriver:Read` since
#4018 —
it only reads a core atomic). AML values cross as flat 32-byte quads,
not a shared `repr(C)` struct: the in-tree rule (see the USB export's
comment in `kabi.rs`) is flat C arguments, one per value field, so the
signature CRC covers every field instead of only a struct type name.
Unload is explicit per family — `unregister_module_acpi_drivers`,
`unregister_module_notify_shims`, `unregister_module_leds`,
`unregister_module_triggers` at both retire sites — because
`unregister_exports_of` only sweeps the module's own KSYMTAB entries
and cannot drive hardware off or call `remove` callbacks.

The newest cap-gated family after that is `CpufreqDriver`
(`CapKind::CpufreqDriver`, `0x008A`), phase 1 of the cpufreq-modules
track (tracker #2932): `narf_register_cpufreq_driver` /
`narf_unregister_cpufreq_driver`, `narf_rdmsr_safe`,
`narf_wrmsr_safe` — all gated — plus `narf_cpuid` and
`narf_cpu_current`, which are ungated (unprivileged reads). All
arguments are flat C primitives, one per value field, so the
signature CRC covers every field: the six driver callbacks cross as
six flat `usize` addresses, not a shared `repr(C)` ops struct (a
deliberate deviation from the KABI design record's §4.1/§4.7, for
the same reason as the platform family's §4.9 deviation — a
struct-pointer argument's CRC covers only the struct's name, not
its layout). One driver at a time; unload is explicit —
`unregister_module_cpufreq_drivers` at both retire sites — because
a dangling callback address on the tick path would be a fatal
fault. Phase 1 proves the exports resolve and the cap gates; the
core does not call any driver callback yet. Phase 2 (core refactor)
owns: the tick-through-the-gate entry path and its accounting, the
core re-resolve on late registration, the kind-vs-hardware `-ENODEV`
check (deferred from phase 1 because calling the caching backend
probe from registration could poison the backend cache on a machine
whose AML namespace is not built yet), and the `-EBUSY` refusal
while a tick is in flight.

### 2. Domain placement

Every NARF module declares a `target_domain=<name>` author hint in its
manifest. A caller holding `CAP_SYS_MODULE` may override the hint with
`domain=<name>` in the load-parameter string. The loader resolves the
effective value before mapping, rejects `DomainId::FRAME` unconditionally for
runtime-loaded text, and records the resulting `DomainId` on the image.
Statically linked drivers retain their compile-time Frame placement.

Boot-critical modules use the same loader and policy path. The
bootloader-supplied command line may name comma-separated initramfs images with
`modules_load=` and apply one operator placement override with
`modules_domain=`. The autoload initcall runs after KSYMTAB and trust-root
initialization but before `Stage::Device`, allowing a module to register its
hardware match before PCI probing. It is an explicit image list, not a
dependency or device-alias resolver; signatures, ABI and capability checks,
and the runtime-text ban on `FRAME` remain unchanged.

`invoke_init` / `invoke_exit` bracket lifecycle code with that domain. Exit also
sets and restores the module execution owner so device KABI operations can
quiesce its resources before removal. Bus
callbacks go through an owner-aware call gate that looks the module up by its
non-reused `ModuleId`, pins it while Live, enters the same domain, records the
per-CPU callback owner for handle checks, invokes the C-ABI thunk, and restores
both contexts. IRQ module text is deferred to an executor task through this
gate; network TX also enters through the same lifecycle/domain discipline.
Module text never runs in the FRAME hard-IRQ handler.

**Status on x86_64: enforced, in one direction.** Every image page carries
the selected protection key. Entry dispatches through the active
`DomainPrimitive`: PKS narrows `IA32_PKRS`; PCID switches to the domain's
PML4 clone. Under PKS the kernel and the selected module domain remain
reachable while other driver domains fault. PCID confines only the regions
it gives a PML4 slot of their own (`docs/DOMAIN_BACKENDS.md`), and module
images and module memory are not among them yet.

So under PKS a module cannot reach another driver domain's memory —
deliberately or by accident. Linux has no equivalent; a misbehaving driver there can
corrupt anything.

**What this does NOT do is wall a module off from kernel core.** Domain
0 stays reachable for the duration, because a module that cannot call an
exported function or read a kernel global cannot do anything. Closing
that direction means a gate on every export — an MSR write on each
kernel call a module makes — and the cost has to be measured before it
is anyone's default. It is the remaining half of this section, not a
detail.

The scope is entered per module entry (init, exit, probe, deferred IRQ, poll,
and network TX callbacks), not per exported-kernel call, and restores
unconditionally.

**aarch64 enforces allocation domains, not executable-image tags.** With MTE
present, `narf_kmalloc` uses the per-domain heap, entry clears `PSTATE.TCO`
and enables synchronous checks, and cross-domain or untagged accesses to
those allocations fault. Module image pages remain plain Normal memory:
instruction fetch and PC-relative rodata pointers do not carry allocation
tags, so tagging the image makes ordinary compiler-generated ADRP references
fault. The image is still private and W^X-sealed. Without MTE, aarch64 has no
domain-enforcement fallback today.

**Module memory without PKS or MTE.** `narf_kmalloc` still serves a module from
its own domain's window, never from the kernel's heap, but nothing keeps other
modules out of it. The first such allocation logs that. PCID does not change
this: it confines whole PML4 slots, and the windows share one. A module's image
and statics are in the same position there, so refusing the allocation would
isolate nothing, and a Rust module traps when an allocation is refused.

**What an export allocates.** An export runs in the domain of the module that
calls it, but what it makes is the kernel's: `KabiCrossing` opens a
shared-allocation window for the call, on every backend. An export that hands
memory to the module (`narf_kmalloc`, the DMA buffers and the frame pools) names
the module's domain itself (`kabi::caller_domain`). A callback into the module
sets the window aside. Which module runs is part of the task: an export may
sleep, and the CPU then runs another task, which is no module's.

#### KABI bypass census closure (#4018)

The census remainder is closed as follows; each item names where
its enforcement or its owning programme lives, so this table is
the claim, not a summary of one:

| # | Bypass / gap | Disposition |
|---|---|---|
| 1 | Defined-but-unplaced (`SHN_ABS`/`SHN_COMMON`/reserved) symbol relocates to raw `st_value` | Rejected in `relocator.rs`; no raw-address fallback |
| 2 | `SHN_ABS` lifecycle symbols honoured verbatim | Refused in production (`loader.rs`); section-relative required, ABS only behind the e2e fixture path |
| 3 | Relocation addend escapes the export (`S + A`) | Imported symbols accept only the canonical addend per reloc type (`-4` x86_64 PC-relative, else `0`); local `st_value + A` must stay in-section |
| 4 | FRAME-open runtime: CPL0 module, kernel memory reachable | **Documented weaker claim, by decision:** KABI + caps are a link gate plus cross-driver isolation, not kernel-core isolation (this section, top of file). Closing FRAME is #4011 S5 / #4165, perf-gated on PKS hardware (`docs/FRAME_CONFINEMENT.md`); it is not claimed here |
| 5 | Cap check ignored the manifest `Right` | Required right is carried on the export and checked under the subset lattice (`symbols::resolve`); `X:Read` never resolves a write export |
| 6 | Ungated driver registration + owner-0 attribution | `narf_register_{pci,pci_class,usb,sdio,dt}_driver` are `BusDevice:Write`-gated and refuse owner-0 registration, which unload would never sweep; pinned by `smoke_kabi_registration_exports_are_gated` |
| 7 | Module-to-module exports: dead path, shadowing | No `narf_register_export` KABI exists and none is added: `register_export*` is in-kernel only, a different owner may not shadow an existing export, same-owner replacement is idempotent, and provider references are pinned at resolve time (§6) |
| 8 | Builtin drivers have no execution domain | **Documented, by decision:** statically linked drivers run in FRAME with the TCB; `BUILTIN_DOMAIN`-style constants tag DMA/allocations, they do not enter a domain. The isolation path for a builtin driver is conversion to a `.ko` (#3944) or builtin callback scoping (#4011 S4); neither is claimed done here |

Items 4 and 8 are the two halves of one statement: today,
hardware domains isolate loadable modules from each other, and
nothing isolates any driver — builtin or loadable — from kernel
core. Any text claiming more than that is wrong until #4011
S4/S5 land and are verified.

### 3. Versioned ABI

Linux's `MODVERSIONS` mechanism is a per-symbol CRC over the
function signature. NARF preserves that idea (the per-export `crc`
field) and adds a coarser whole-kernel `kernel_abi=` hash carried
in every module's manifest.

`kernel_abi` is a 32-bit hash **derived from the export table**:
`kabi::table_hash` folds every `(name, crc)` pair of the `kernel_abi!`
table, order-independently. `cargo narf` stamps a module with the same
hash, so exports from outside the table (the frame's two stack-protector
symbols, a `narf_export!`) are not part of it. The manifest parser refuses to load a module whose
`kernel_abi` doesn't match. This catches the "wrong kernel" case
without needing per-symbol CRC bookkeeping for the common case.

Earlier drafts of this document planned to hash the LTO image instead.
Hashing the export table is better on the axis that matters: it changes
exactly when the thing modules depend on changes, and not when an
unrelated subsystem is recompiled. An image hash would reject every
module on every kernel rebuild, which trains people to ignore it.

Because the hash is derived, registration has to come first — see the
ordering note on `register_initcalls`. The hash cannot drift from the
surface it describes, because there is nowhere for it to drift to.

Per-symbol CRCs still apply — they catch the harder case where the
kernel ABI hash matches but a single subsystem's signature
changed. Enforcement lives on the load path: `cargo narf build
build-module` writes one `{ u32 crc; char name[64]; }` entry per
imported symbol into a non-alloc `.narf_versions` section in the
`.ko`, and the loader parses the section once in `build_image`,
before any relocation, handing each symbol's expected CRC to the
resolver (`symbols::resolve`). A mismatch aborts the load with
`RelocatorError::CrcMismatch`, naming the symbol and both CRCs (the
kernel's registered CRC and the module's expected CRC), and logs
`<module>: disagrees about version of symbol <name>` on the console.
A `.ko` with no `.narf_versions` section, or an imported symbol with
no entry in it, is rejected (`LoadError::MissingVersions` /
`RelocatorError::MissingVersion`) — fail closed, no force-load in
v1. Userspace sees `-ENOEXEC` via the existing
`LoadError::Relocator` mapping. The whole-table hash still runs
first, at manifest-parse time; the CRC is the precise per-symbol
gate, and the only check that can cover module-provided symbols,
which the boot-frozen hash cannot see.

The copy-mode wireless additions are `narf_wireless_open`,
`narf_wireless_submit`, `narf_wireless_poll`, `narf_wireless_cancel` and
`narf_wireless_close`, plus the additive `narf_wireless_open_with_event`,
which opens with a per-session event callback for native→module
control-plane events (family `WIFI` scan/connect/key) instead of
tunnelling them through the netif `tx_callback`. They preserve all older export signatures and use
the same CRC/whole-table hash machinery. Each requires the existing
`NetIface` manifest declaration; runtime authority still comes from the
invoking module's exact current PCI probe context. Protocol payloads have
their own explicit family/version and bounded little-endian records; no
Rust trait, firmware view, DMA pointer or future crosses this ABI.
See [the datapath contract](DATAPATH_ABI_DESIGN.md#wireless-copy-mode-host-services)
for completion, cancellation and unload ownership.
A PCIe driver that programs its own interrupt sources and walks DMA rings
from the CPU (ath11k) also has `narf_pci_identity`, `narf_msi_enable` /
`narf_msi_set_enabled` (aligned multi-message plain MSI), `narf_pcie_aspm`
(Link Control's ASPM field only) and `narf_dma_alloc_mapped` (a coherent
buffer under an address limit, with its CPU mapping — see the
[DMA safety decision](DATAPATH_ABI_DESIGN.md#dma-safety-the-load-bearing-decision)),
plus the device-independent `narf_udelay`, `narf_preempt_disable` /
`narf_preempt_enable`, `narf_sleep_lock_begin` / `_end` / `_wait`, `narf_random_bytes`,
`narf_smbios_read`, `narf_firmware_signed` and `narf_module_param`. Each is
additive and goes through the same CRC/whole-table hash and cap-at-resolution
gates.
A driver with byte- and word-addressed control registers (rtlwifi, `rtl.ko`)
also has `narf_bar_map_control` (Device attributes regardless of the BAR's
prefetchable bit) and `narf_mmio_read8/16` / `narf_mmio_write8/16`, with the
32-bit accessors' handle and bounds rules
([design](DATAPATH_ABI_DESIGN.md#control-bars-and-816-bit-mmio)).
The exit hook now saves/sets/restores the same execution-owner context as
probe/poller gates, so owner-scoped cleanup addresses the exiting module's
existing resources. State/refcount/domain admission is unchanged; mandatory
bus teardown still supplies cleanup when an exit hook omits it.

## Where module memory lives

Physical provenance is irrelevant — `module_text::alloc` takes ordinary
buddy frames, no contiguity, no zone. Everything load-bearing is about
the virtual address and the permissions, which is also how Linux does
it (`execmem_alloc_rw` hands back vmalloc'd, scattered frames). Neither
the heap nor the module window is swappable: NARF's `SwapVictim` is
keyed on a user `pml4_phys` plus VA, and nothing enumerates kernel
frames as candidates.

The window placement is the load-bearing choice, and it is forced by
relocation range:

```text
  x86_64   PML4[511] PDPT[510]  0xFFFF_FFFF_8000_0000  kernel image
           PML4[511] PDPT[511]  0xFFFF_FFFF_C000_0000  module images
```

rustc emits calls to exported kernel symbols as `R_X86_64_PLT32` — a
signed 32-bit displacement. A module more than 2 GiB from the kernel
cannot be relocated at all, only rejected. Sitting the window directly
above the kernel image keeps every module within ~1.25 GiB, so PC32 and
PLT32 resolve directly and no PLT is needed. Linux places
`MODULES_VADDR` the same way for the same reason.

A GOT *is* needed, for a different reason: the kernel target builds with
`-Z plt=no`, so LLVM reaches a symbol it cannot prove local — in practice
the `memcpy`/`memset` libcalls of out-of-line `core`/`alloc` code — as
`call *sym@GOTPCREL(%rip)`. That instruction loads a pointer from a GOT
slot; `ld -r` leaves the relocation pending, so the loader reserves one
8-byte slot per `GOTPCREL`-family relocation at the end of the
read-only region, writes each resolved address there, and points the
displacement at the slot (`crate::got`). The slots are sealed read-only
with `.rodata`.

The BPF text window (slot 273, ~131 TiB away) would overflow every such
relocation. `bpf_text` gets away with that placement because the JIT
emits absolute `mov rax, imm64` + `call rax` and does not care about
distance; a module compiled by LLVM as an ordinary relocatable object
does.

PML4[511] already exists in every address space and `new_user_pml4_on`
snapshot-copies PML4[256..512] **by value**, so every root holds the
same PDPT frame by pointer. Populating PDPT[511] inside it propagates
with no reservation step and none of `bpf_text`'s §4.1 boot-ordering
hazard.

Module mappings are deliberately **not** GLOBAL. They are unmapped at
`rmmod`, and several TLB-flush paths retain global entries, which would
leave a stale executable translation on an idle peer. `bpf_text` does
set GLOBAL, and may, because its VA is never recycled.

### aarch64 needs veneers

```text
  aarch64  L0[510] L1[511] 0xFFFF_FF7F_F800_0000  module images
           L0[511] L1[0]   0xFFFF_FF80_0000_0000  linear map: phys 0-1 GiB
           L0[511] L1[1]   0xFFFF_FF80_4000_0000  linear map: phys 1-2 GiB
           L0[511] L1[2]   0xFFFF_FF80_8000_0000  linear map: phys 2-3 GiB
```

aarch64 goes **below** `KERNEL_VIRT_BASE`, and the reason is worth
stating because the obvious placement is wrong.
`PhysAddr::kernel_mut_ptr` is `phys | KERNEL_PHYS_OFFSET` for *every*
physical address, so everything from `KERNEL_VIRT_BASE` upward is the
linear map's image of RAM. The L1 slots `boot.S` leaves empty are not
free address space — they are the images of physical memory the boot
map has not needed to populate. Slot 2 is the image of physical
2–3 GiB, so a window there aliases live frames on any machine with more
than 2 GiB, which QEMU's 2048 MiB default already is. That mistake was
made here and cost a hard fault; the smoke now asserts
`MODULE_VA_BASE + MODULE_VA_USABLE <= KERNEL_VIRT_BASE` rather than
anything about which slots boot.S writes.

Below the base the linear map cannot reach, because it only ever adds.
L0[510] is untouched by boot.S, by the BPF windows (L0[273], L0[275])
and by vmalloc (L0[384]).

Veneers are still required: the window is ~1.1 GiB from kernel text and
`R_AARCH64_CALL26` reaches ±128 MiB. Nowhere is close enough — the GiB
adjacent to the kernel image *is* the linear map.

So `src/plt.rs` emits `adrp x16 / add x16 / br x16` trampolines into an
arena at the end of the module's own text, within branch range of every
call site. x16 is free to clobber: AAPCS64 requires a conforming
program to assume a veneer altering IP0/IP1 may be inserted at any
branch exposed to a long-branch relocation. The arena is sized from a
per-relocation over-count and folded by target at emit time, as Linux's
`count_plts` does.

For module-local data addressed with ADRP, the loader also relocates the
following ADD or 32-, 64- or 128-bit load/store. It encodes the low 12 bits
of the symbol plus addend in units of the access width. The Intel GPU
module's PCI registration code uses the 128-bit form.

ADRP reaches ±4 GiB, so with the window 1 GiB out no second-order
veneer is needed. If the window ever moves further, Linux's
`module_emit_veneer_for_adrp` is the piece to add.

## Pipeline

```
                 ┌─────────────────┐
                 │ init_module(2)  │
                 │ finit_module(2) │
                 └────────┬────────┘
                          │ image bytes
                          ▼
                ┌─────────────────┐
                │ format dispatch │  raw ELF or NRFCMOD v1
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ sign::verify    │  compressed: before allocation/decode
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ LZ4 decode      │  compressed only; exact 32 MiB bound
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ elf + manifest  │  raw identifies before signature for
                │ identify        │  Linux-.ko compatibility classification
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ sign::verify    │  raw only; compressed already verified
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ domain::resolve │  domain= override, else target_domain
                │                 │  → DomainId; reject FRAME
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ W^X invariant   │  reject SHF_EXEC + SHF_WRITE
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ plan_layout     │  group by permission, page-align each
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ module_text::   │  map RW+NX at the module VA window
                │ alloc           │
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ copy sections   │  to their final addresses; zero .bss
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ relocator       │  walk .rela.* + apply IN PLACE
                └────────┬────────┘  (+ aarch64 PLT veneers)
                         ▼
                ┌─────────────────┐
                │ find init/exit  │  narf_module_init + _exit symbols
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ params::parse   │  .narf_kparams k=v lines
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ module_text::   │  text → RX, rodata → RO, aliases closed
                │ protect         │
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ insert_unique   │  refuse a duplicate name
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ pin providers   │  refcount each module linked against
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ invoke_init     │  state Loading → Live
                └────────┬────────┘
                         ▼
                ┌─────────────────┐
                │ install sysfs   │  /sys/module/<name>/, once Live
                └─────────────────┘
```

`/sys/module` is the module kset `narf_filesystem::sysfs::module_kobject`
owns, shared with built-in parameters (`add_builtin_param`). A module
named like a built-in that published there is refused at the name claim
with `AlreadyLoaded` (`mod_sysfs_init` finds the name in the kset), and
its unload never removes a built-in's kobject.

Every failure after `module_text::alloc` unmaps the image before
propagating — `build_image` exists to funnel them through one
`module_text::free`.

The pipeline is hard-cutover: every error along the way aborts the
load without leaving partial state. We don't support "load with
warnings". The single exception is `Loading` state, which exists
only briefly between layout completion and `invoke_init`.

## Trust model

There are three trust tiers:

  1. **Signature-verified.** Production boot installs the signature
     verifier. A trailer carries an Ed25519 signature over `BLAKE3(payload)`,
     a pure ML-DSA-65 signature over the payload (context `narf-module-v2`),
     or both, each with the SHA-256 fingerprint of a public key provisioned
     at build time through `NARF_MODULE_TRUSTED_KEYS` /
     `NARF_MODULE_TRUSTED_MLDSA_KEYS`; every signature present must verify,
     and `NARF_MODULE_SIGNATURE_POLICY` (any / pq / dual) decides which
     kinds are required. Payload is either the raw ABI-stamped ELF or
     the complete `NRFCMOD` header + compressed LZ4 bytes. Compressed input is
     authenticated before its lengths are trusted or the decoder runs.
     Missing, unknown, malformed, and invalid signatures fail closed. Unsigned
     images require the explicit developer/CI-only `module-allow-unsigned`
     feature.

  2. **Cap-mediated.** Symbols can require caps. A module that
     wants `narf_block::register_block_device` must declare
     `required_caps=BlockDevice:Write` in its manifest. The kernel
     enforces this at link time.

  3. **Admin-only.** All three syscalls are gated on `CAP_SYS_MODULE`,
     matching Linux (`kernel/module/main.c::may_init_module`, and the
     inline test in `delete_module`). The check runs BEFORE any argument
     validation, so an unprivileged caller cannot use these calls to
     learn which addresses are mapped or which descriptors are open.

     The richer per-action object-capability (`Cap<Process, Invoke>`)
     this section once described is not wired, and is a smaller gap than
     it sounds: Linux draws the line at CAP_SYS_MODULE too, so nothing
     about module loading is currently *less* gated than Linux.

  4. **Operator-placed.** The signed `target_domain=` field is an author hint,
     not self-granted trust. `domain=<name>` in the load parameters selects
     the effective isolation frame, subject to the hard `FRAME` exclusion.

## W^X enforcement

Every loadable section is scanned for `SHF_EXECINSTR | SHF_WRITE`.
A section with both is rejected on principle — kernel-mode JIT is
out of scope and a module that wants both is more likely buggy
than principled.

That check is about the *ELF*. The mapping is enforced separately, by
`narf_memory::module_text`:

  * Sections are grouped by permission and each region page-aligned, so
    text, rodata and data can be sealed independently. Linux splits the
    same space seven ways (`enum mod_mem_type`), separating
    `ro_after_init` and giving `.init.*` its own trio so the init region
    can be **freed** once init returns. We have three regions and do not
    reclaim init yet; the layout is a loop over `REGION_ORDER` so both
    are additions rather than a rewrite.
  * Pages are mapped RW+NX, relocated in place, then flipped — text to
    RX, rodata to RO.
  * **The alias matters as much as the mapping.** The frames backing
    module text are also visible through the kernel's linear map, which
    is RW. `protect` closes that via `text_poke::protect_ro` *before*
    publishing the executable mapping, so a failure leaves nothing
    executable. `free` restores it before the frames go back to the
    buddy — skipping that hands the next owner memory it cannot write.
  * On aarch64 `text_poke::can_protect` refuses sub-2-MiB ranges:
    making one 4 KiB frame of a live 2 MiB linear-map block read-only
    needs break-before-make on the kernel's own map. The alias stays
    writable there, which is the same fallback `bpf_text` takes and the
    same refusal Linux arm64 makes.

Prior to this, the loader relocated each section into a `Vec<u8>` on
the kernel heap and used the buffer's own address as the runtime
target. Every kernel window is NX, so a real module faulted on its
first instruction; nothing caught it because the end-to-end smokes
pointed their `SHN_ABS` lifecycle symbols at in-kernel functions and
never executed a relocated byte.

## Per-export CRC versioning

Each `KernelExport` carries a `crc: u32`, computed from the function's
signature — the same scheme Linux uses for `MODVERSIONS`.

This was deferred to "build-system integration"; it turns out none is
needed. The `kernel_abi!` macro in `src/kabi.rs` sees the argument and
return type tokens, so it hashes them at compile time with
`crc_for_signature`. Change a parameter and the CRC changes. This is
MODVERSIONS without genksyms.

When a kernel build changes a signature, the export's CRC
changes. A module compiled against the old signature carries the
old CRC in its `.narf_versions` section; the loader hands that CRC
to the symbol resolver, which returns
`ResolveError::CrcMismatch`, and the load aborts with
`RelocatorError::CrcMismatch` before any module code executes —
the image is freed, nothing is registered, and userspace sees
`-ENOEXEC`. The section is generated by `cargo narf build
build-module` from the kernel's own export table, so no module
source changes are needed; every existing `.ko` must simply be
rebuilt through the new `build-module` to gain the section. A
`.ko` without it, or an imported symbol with no entry in it, is
rejected outright (fail closed). Scope in v1 is kernel exports
only: no in-tree module registers a KSYMTAB export, so
inter-module CRC is a follow-up, with a `--symvers` extension
point for provider tables.

## §6 Per-module symbol ownership and unregister-on-unload

Prior to Wave-29 there was a use-after-free gap: `register_export` added
symbols to KSYMTAB unconditionally at module init time. On
`sys_delete_module` the exports persisted, and a subsequent `resolve` call
could return a dangling address pointing into freed module memory.

This is now fixed. The implementation follows Linux's
`kernel/module/kallsyms.c::module_kallsyms_lookup_name` (per-module symbol
table) and `kernel/module/main.c::free_module` (the sweep point).

### Design choice: Design A — owner-id field on each KSYMTAB entry

Each `KernelExport` carries an `owner: ModuleId` field. In-tree exports
use `KERNEL_MODULE_ID = ModuleId(0)`. LKM exports use a per-module
`ModuleId` assigned at load time from `symbols::alloc_module_id()`.

Design B (side-table of ModuleId → Vec<name>) was considered and rejected:
KSYMTAB is small (tens to low hundreds of entries), so the single-pass
`retain()` sweep in `unregister_exports_of` is cheaper than maintaining a
two-structure invariant.

### API

```rust
/// Permanent kernel export — KERNEL_MODULE_ID owner.
pub const KERNEL_MODULE_ID: ModuleId = ModuleId(0);

/// Allocate a fresh ModuleId for a loading module.
pub fn alloc_module_id() -> ModuleId;

/// Register with explicit owner (for callers that need control).
pub fn register_export_owned_by(owner: ModuleId, export: KernelExport) -> bool; // false = refused shadow

/// Register using the current init-attribution context.
/// Outside invoke_init this is KERNEL_MODULE_ID (permanent).
pub fn register_export(export: KernelExport) -> bool;  // thin wrapper, not a shim

/// Sweep all KSYMTAB entries owned by module_id. Returns count removed.
/// Called from sys_delete_module after invoke_exit, before registry::remove.
pub fn unregister_exports_of(module_id: ModuleId) -> usize;
```

The existing `export(name, addr, crc)` and `export_with_cap(...)` helpers
are unchanged in signature — they route through `register_export` which
reads `current_init_id()` to auto-attribute. Callers outside any init
context (boot code) get `KERNEL_MODULE_ID` automatically.

### Init-attribution context

`loader::invoke_init` brackets the module's `narf_module_init` call with:

```rust
symbols::set_init_context(module.id);   // arm
let rc = init();
symbols::set_init_context(KERNEL_MODULE_ID);  // restore (even on error)
```

This means an LKM's init can call the bare `narf_export!` macro and the
symbol is automatically tagged with the right owner — no API change to
module authoring required. Linux uses `module->init_layout` and
`current->mm` for analogous context tracking.

### Unload sweep

`sys_delete_module` calls `symbols::unregister_exports_of(module.id)`
after `invoke_exit` returns but before `registry::remove` drops the Arc:

```rust
unsafe { loader::invoke_exit(&module) }.map_err(...)?;
let _removed = symbols::unregister_exports_of(module.id);
registry::remove(name);
```

### Verified by e2e smoke 4

`modules/e2e::e2e_unload_cleans_proc_and_sys` (formerly a deferral) now
asserts:
  1. Symbol visible after load (resolve returns Ok).
  2. Symbol gone after unload (resolve returns Err(Unknown)).
  3. Symbol reappears after re-load (idempotency across ModuleId allocation).

### Deferred items

  * ~~**Per-symbol export reference counting.**~~ **Done.** `Resolution`
    carries the owning `ModuleId`, the relocator records every non-kernel
    owner it resolves against, and `sys_init_module` takes a reference on
    each provider before calling init. A provider with a live consumer
    answers EBUSY. This is `try_module_get` moved from per-call to link
    time, which matches how NARF already handles cap requirements (§1).

  * ~~**A task preempted inside module code.**~~ **Closed**, by an
    invariant rather than a grace period: module text is entered only
    through `init`, `exit` and the module call gate
    (`call_in_module_context`, behind every PCI/USB probe, poller, IRQ
    pump, USB completion, netif TX and block request), and each entry is
    accounted for under the module's state lock.
    - A gate call checks Live and takes a reference under the state lock
      and holds it until module text returns.
    - `invoke_exit` moves Live → Going under the same lock, only with a
      zero reference count, so no call is inside the module once it
      succeeds and none can enter afterwards.
    - It refuses a module that is still Loading (`init` runs without a
      reference) and one already Going or Dead (a second unload would run
      `exit` twice, possibly after the first unmapped it), both `-EBUSY`
      as in Linux `delete_module`.
    - Calls into another module's exports are pinned by the dependency
      references above.

    A refused unload changes nothing, so a busy module keeps working;
    retry is the caller's (Linux `rmmod` behaves the same). A grace
    period would only be needed if module text could be entered *without*
    the gate; adding such a path means adding its accounting too.
    `modules/e2e` covers unload during init, a concurrent second unload,
    unload from inside a call, and e1000.ko unloading, reloading and
    driving its NIC again.
  * ~~**A provider can unload between resolve and pin.**~~ **Closed**
    by pinning at resolve time: the relocator calls `pin_module`
    (Linux `strong_try_module_get`, `kernel/module/main.c:184`) the
    moment it resolves a non-kernel owner, under the provider's state
    lock, and the pin becomes the consumer's dependency reference; a
    load that fails after relocation drops the pins it took. This was
    the one remaining hole in the "no grace period needed" argument:
    the gate + state-lock invariant covers every *execution* entry
    into module text, but `resolve` used to hand out a bare address
    with no pin, so a concurrent unload could sweep and unmap it
    before the post-load reference was taken. No
    `synchronize_rcu` equivalent is needed: NARF has no RCU readers
    of module text (the registry hands out `Arc`s under a spinlock,
    `/proc/modules` reads metadata only, and every KSYMTAB lookup
    holds the table lock), and every execution entry is now pinned
    from first use. Linux's unload grace period is likewise not a
    timer or a `stop_machine` — it is refcount drain to zero, the
    GOING state blocking new `try_module_get`, `async_synchronize_full`
    after `exit`, and `synchronize_rcu` before the text is freed
    (`kernel/module/main.c:774`, `:881`, `:1465` at v7.4-rc5) — and
    NARF now has the same shape, with the RCU step vacuous here.
  * **Livepatch.** Symbol ownership interacts with livepatch if a patched
    symbol is later unregistered; deferred until livepatch lands.
  * **`__reset_for_test` resets the MODULE_ID_ALLOC counter.** Tests that
    call `__reset_for_test` between loads get fresh IDs — adequate for
    in-kernel test isolation, but counter exhaustion at 2^64 is theoretical.

## §6.1 Mount-held module references (unload vs mount)

Linux holds a module two ways while it is in use by a mount, and NARF now
mirrors both:

1. **The filesystem's own module** — Linux takes `__module_get(fs->owner)`
   when a superblock is created (`fs/super.c:875`, via `sget_fc`) and drops
   it on the last `put_super` (`fs/super.c:427` → `put_filesystem` →
   `module_put`, `fs/filesystems.c:71`). The mount lookup itself takes only
   a transient reference: `get_fs_type` → `try_module_get(fs->owner)`
   (`fs/filesystems.c:388`), released once the mount context exists
   (`fs/namespace.c:3967`). NARF: `FsInstance::owner_module` (default
   `None`; a module filesystem overrides it with its owner's id) is pinned
   when the `Mount` is attached and released when the mount goes away.
   No filesystem module exists yet (G13), so this half is the hook the
   first one will use — built-ins pin nothing.
2. **The block device's owning module** — Linux pins `disk->fops->owner`
   while the device is open (`block/bdev.c:994`, released on close at
   `:1040`/`:1192`). NARF has no block open/close, so the mount takes the
   pin instead: the mount source (`/dev/<name>`) is resolved to the
   module disk's owner (`module_block::owner_of_disk`) at attach and
   released on unmount. A mounted root on a module disk therefore refuses
   `delete_module` with `-EBUSY` until the mount goes away — which, for
   root, is never, and that is the correct answer: Linux cannot `rmmod`
   the driver of its root disk while root is mounted either.

The pin lives on the `Mount` as an `Arc<ModuleMountPins>` guard, so
namespace clones, bind mounts, `pivot_root` reattachments and the
`attach_old_root` copy share the hold and the last one out releases it.
The hooks live in the filesystem crate as function pointers installed by
the modules crate's `modules-abi` initcall (the filesystem crate cannot
depend on the modules crate); with no hooks installed mounts proceed
unpinned, which is correct because no module can be loaded yet then.

Known gap: a LUKS root (`/dev/mapper/<name>`) names the device-mapper
mapping, not the disk, so the mount source resolves to no owner and the
underlying module disk is unpinned. The pin needs the dm mapping's
backing device resolved before the mount, which is follow-up work — a
root-disk `.ko` behind LUKS must not ship as unloadable-safe until it
lands. (Driver bind itself pins nothing in Linux either —
`drivers/base/dd.c` holds no module reference on probe; the driver's
`exit` unregisters it — so NARF's bus retire sweep on unload is the
faithful shape there.)

## Open questions / future phases

  * **modprobe userspace daemon.** A userspace tool that walks
    `/lib/modules/`, resolves `depends=`, and submits modules in
    the right order. Currently the kernel exposes the syscalls
    only.
  * **Auto-generated symbol-export pages.** Doc-tool plumbing to
    surface every `narf_export!` site in the rendered API docs.
  * **KASLR-aware fixup.** When the kernel slides at boot, the
    `KSYMTAB` addresses need to be relocated. Phase 1 assumes a
    fixed kernel base.
  * **Livepatch.** Linux's livepatch model leans heavily on the
    module loader. A future NARF livepatch system would reuse
    the relocator + cap-typed exports machinery.
  * ~~**Module dependency graph.**~~ **Enforced**, though not via
    `depends=`. Edges come from the relocations actually made, which is
    strictly better than a manifest claim: a module cannot outlive
    something it links against regardless of what its `depends=` says.
    `/proc/modules` reports real holders. What modprobe still owns is
    load *ordering* — nothing yet loads a missing provider on demand.
  * **Notes / build-id.** Module ELF notes (`.note.gnu.build-id`)
    are present but `/sys/module/<name>/notes/` is a placeholder.

## File layout

```
narf-modules/
  Cargo.toml
  DESIGN.md              ← this file
  MODULE_AUTHORING.md    ← how to write a NARF module
  src/
    lib.rs               ← public API + registry
    elf/                 ← ELF64 parsing
      mod.rs
      header.rs
      reloc.rs
      sections.rs
      symbols.rs
    manifest.rs          ← .modinfo parser + Manifest struct
    loader.rs            ← top-level pipeline + image layout
    relocator.rs         ← per-section .rela.* walker
    plt.rs               ← aarch64 long-branch veneers
    got.rs               ← x86_64 GOT slots for GOTPCREL relocations
    kabi.rs              ← the C ABI surface modules may call
    kabi_cpufreq.rs      ← cpufreq-driver registry + MSR/CPUID shims
    module_pm.rs         ← module device system sleep + shutdown adapter
    symbols.rs           ← KSYMTAB + cap-typed exports
    lifecycle.rs         ← state machine + init/exit ABI
    refcount.rs          ← per-module refcount
    domain.rs            ← domain placement
    params.rs            ← .narf_kparams parser
    proc_modules.rs      ← /proc/modules adapter
    sysfs_module.rs      ← /sys/module/<name>/ adapter
    syscalls.rs          ← init_module / finit_module / delete_module
    sign.rs              ← signature-verification hook
    tests.rs             ← module-stub
    tests_smoke.rs       ← in-tree QEMU smokes
```
