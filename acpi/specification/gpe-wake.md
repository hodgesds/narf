# Fixed GPE wake ownership

## 1. Purpose and scope

Lease actual fixed-FADT GPE byte registers for a firmware-owned device wake
route while preserving ordinary SCI/AML dispatch and shared runtime enables.

## 2. Assumptions

Checksummed FADT discovery precedes use. The platform owns Power authority
and resolves the actual device `_PRW`; this register mechanism grants none.
No FADT reparse may race live wake leases.

## 3. Public interface

`GpeBlockInfo` retains address, total status-plus-enable length, first GPE,
GAS address-space ID, bit offset and access-size encoding. A nonzero extended
GAS overrides legacy fields. Byte-port consumers require System I/O, offset0,
access size unspecified/byte, a nonzero even byte count and a whole block
within the 16-bit port space. MMIO/unsupported GAS never becomes truncated
port I/O. Missing blocks are cleared by a later parse rather than inherited.

`gpe_wake::supported(number)` validates that one unambiguous actual block
covers the GPE. Wake leases currently admit GPE0–127, matching deferred SCI
ownership, and x86_64 only. `unsafe claim(number)` requires the current
platform Power invocation and its source-validated `_PRW`. It returns an
opaque `WakeGpe`. `enabled()` is the actual enable readback: false retains
ownership for cleanup and never authorizes sleep. `unsafe release(&mut token)`
requires the same current platform authority and exact token, restores the
runtime enable and verifies it. Failure retains the token.

`claim_with_prepare(number, prepare)` runs atomic observation reset under
exclusive CONTROL, after the Busy check and before ARMED/enable. A competing
claim never clears the existing owner's hit. `release_with_complete(token,
complete)` consumes old observations under the same CONTROL handoff after
terminal readback and before a successor may claim; inactive tokens never
run that callback. Callbacks must not allocate, block or re-enter GPE control.
An in-flight shared interrupt may conservatively wake a successor; no old
host cleanup may clear a successor's recorded event.

`armed(number)` and `any_armed(bits)` are atomic-only hard-IRQ queries. They
grant no authority and do not execute AML. `enable_gpe` uses the same enable
register serialization; a runtime enable requested while a lease exists
survives release. IRQ-safe GPE status read/clear functions retain their
existing behavior and reject unsupported GAS geometry.

The `kernel-test` feature supplies scoped RAM/W1C register fixtures. These
install no SCI, firmware route or Power grant and are absent from production.

ACPI device wakeup (`narf_power::acpi_device_pm`) uses ACPICA's reference
model on the same slots: `acpi_enable_gpe(number)` / `acpi_disable_gpe(number)`
keep a runtime reference count (`runtime_count`, at most 255; `Busy` is
`AE_LIMIT`, `Stale` a disable with no reference); the first reference clears a
stale status of a GPE that was off and sets its enable bit, the last clears it
unless a runtime enable or a lease still needs it. `acpi_set_gpe_wake_mask`
sets `enable_for_wake`. A lease is both a runtime and a wake enable; a lease
release keeps the bit while a reference is held. `disable_all_gpes`
(`acpi_hw_disable_all_gpes`: every enable byte 0, every status byte cleared),
`enable_all_wakeup_gpes` (wake mask only), `enable_all_runtime_gpes` and
`clear_all_gpe_status` rewrite whole blocks from the slots. `runtime_refs` and
`in_wake_mask` report a slot. `acpi_hw_legacy_sleep(slp_typ_a, slp_typ_b)`
(x86_64, unsafe: `_PTS` ran) clears WAK_STS, disables every GPE, clears all
ACPI status (`clear_acpi_status`: PM1 `PM1_STS_ALL_FIXED` and every GPE),
enables the wake GPEs only, then writes PM1 control twice (SLP_TYP, then
SLP_TYP | SLP_EN), as ACPICA does before a sleep state.

## 4. Invariants

One wake lease owns a GPE at a time. Register read/modify/write preserves
neighboring bits. Already-enabled shared GPE status is never cleared by a
new claim; disabled stale status is acknowledged before enable. The armed
mask precedes enable, and cleanup clears it only after terminal readback.
Dropping a token never fabricates hardware cleanup; the power owner retains
it through failure. Unsupported or changed block identity causes no I/O.

## 5. Architecture

x86_64 byte-port FADT blocks are implemented. System-Memory GAS and aarch64
platform wake routes remain unsupported; no architecture fallback is assumed.

## 6. Dependencies

ACPI FADT, IRQ-safe byte-register serialization, actual SCI dispatch and the
power subsystem's explicit platform authority/retained route owner.

## 7. Stage assignment

Stage5 device wake infrastructure. Software fixtures do not qualify a board's
PME wiring or physical wake behavior.

## 8. Open questions

External GPE devices, PowerResource packages, MMIO GAS and aarch64 wake
delivery require their own source-backed owners. Native PCIe Root Port PME
service is a separate path requiring explicit bridge authority and IRQ setup.
