# IOAPIC routing

## 1. Purpose and scope

MADT-backed x86 interrupt redirection and inspection for device drivers.

## 2. Assumptions

MADT is validated and the IOAPIC MMIO windows are live before use.

## 3. Public interface

`unsafe gsi_route(gsi: u32) -> Option<(u8, u8, u32)>` reads an existing
redirection entry and returns its vector, physical destination APIC ID and raw
low dword. It returns `None` outside the enumerated IOAPIC ranges. Callers must
check delivery/destination mode, polarity, trigger and mask before sharing it.
It does not allocate a vector or grant ownership of an existing route.

`route_gsi_to_vector(gsi, vector, dest_apic: u32, flags)` programs a route.
`program_entry` and `mask` operate on an explicitly probed `IoApicHandle`.
`unsafe park_inherited() -> u32` masks every redirection entry of every
MADT IOAPIC that the previous kernel (Linux, an earlier NARF, or firmware)
left unmasked, returning how many were newly masked; already-masked
entries are never rewritten and every other field is preserved. It runs
once, right after the MADT parse and before any route is programmed
(#4268), so an inherited INTx route naming the source kernel's vector
cannot deliver into this kernel; routes are reprogrammed whole before
unmasking.
Without remapping a destination above 255 fails the route: a
compatibility-format entry has an 8-bit destination field.

Interrupt remapping hooks in here (Linux's IR domain under the IOAPIC
domain):

```rust
pub type RteRemap =
    fn(ioapic_id: u8, pin: u32, vector: u8, dest_apic: u32, flags: u32) -> Option<(u32, u32)>;
pub fn set_rte_remap(f: RteRemap);
pub fn remapped() -> bool;
pub unsafe fn remap_existing() -> (u32, u32);   // (converted, masked)
pub const RTE_HIGH_REMAPPABLE: u32 = 1 << 16;   // bit 48 of the entry
```

Once `narf_interrupts::x86_64::remap::register` installs the hook, every
`program_entry` writes the `(low, high)` words the hook returns (high
first) for the IOAPIC's MADT ID and the pin; a `None` fails the route
instead of writing a compatibility-format entry the remapping unit would
block. `remap_existing` converts the entries routed before the hook (vector
≥ 0x20, not yet remappable), masking any the hook refuses. Under VT-d the
returned low word keeps the vector in bits 7:0, so the EOI broadcast still
matches. Under AMD-Vi bits 7:0 carry the remapping index (the pin): the
real vector of each such pin is kept here, so `gsi_route` and
`mask_entries_for_vector` see the delivered vector, and a level-triggered
line is EOIed at the IOAPIC:

```rust
pub fn eoi_vector(vector: u8);      // after the local-APIC EOI; hard-IRQ safe
pub unsafe fn mask_all();           // mask_ioapic_entries
```

`eoi_vector` (Linux `ioapic_ir_ack_level` → `eoi_ioapic_pin`; the trap
path calls it through `narf_interrupts::eoi_vector`) writes the IOAPIC EOI
register with the entry's vector field from version 0x20, or switches the
entry to edge and back on an older IOAPIC; for every other vector it is one
load. `mask_all` masks every entry of every mapped IOAPIC (the restoring
kernel, before a hibernation image; `restore_all` puts back what
`save_all` saved). `gsi_route`'s destination of a remapped entry is the
entry's index bits, not an APIC ID.

`unsafe set_gsi_masked(gsi: u32, masked: bool) -> bool` sets or clears only
the mask bit of the MADT entry owning `gsi` (vector, destination, polarity and
trigger unchanged); `false` outside every range. It takes the IRQ-safe
`IOAPIC_LOCK` and allocates nothing, so a hard-IRQ handler may call it. A
masked level line stays asserted at the pin; after the local-APIC EOI retires
Remote IRR, unmasking a still-asserted line delivers it again (the
`interrupts::oneshot` contract).

## 4. Invariants

The global IOAPIC lock serializes selector/window access. Inspection never
modifies a redirection entry. Driver setup/teardown must preserve other handlers
on a shared line; inspection and later programming require external ownership
serialization if callers can race.

## 5. Architecture

x86_64 only; aarch64 uses GIC/ITS.

## 6. Dependencies

ACPI MADT, MMIO mappings, IRQ-safe locks and interrupt dispatch.

## 7. Stage assignment

Stage 5 native device interrupt routing.

## 8. Open questions

General reference-counted shared-GSI allocation remains a platform concern.
