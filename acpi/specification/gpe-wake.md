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
survives release. The IRQ-safe GPE status read rejects unsupported GAS
geometry.

The `kernel-test` feature supplies scoped RAM/W1C register fixtures. These
install no SCI, firmware route or Power grant and are absent from production.

ACPI device wakeup (`narf_power::acpi_device_pm`) uses ACPICA's reference
model on the same slots: `acpi_enable_gpe(number)` / `acpi_disable_gpe(number)`
keep a runtime reference count (`runtime_count`, at most 255; `Busy` is
`AE_LIMIT`, `Stale` a disable with no reference); the first reference clears a
stale status of a GPE that was off and sets its enable bit, the last clears it
unless a runtime enable or a lease still needs it. `acpi_set_gpe_wake_mask`
sets `enable_for_wake`, only of a GPE that `acpi_mark_gpe_for_wake` marked
(`ACPI_GPE_CAN_WAKE`), as a device's `_PRW` does for its GPE; any other is
`NotWake` (`AE_TYPE`). A lease is both a runtime and a wake enable; a lease
release keeps the bit while a reference is held. `disable_all_gpes`
(`acpi_hw_disable_all_gpes`: every enable byte 0, every status byte cleared),
`enable_all_wakeup_gpes` (wake mask only), `enable_all_runtime_gpes` and
`clear_all_gpe_status` rewrite whole blocks from the slots. `runtime_refs` and
`in_wake_mask` report a slot. `acpi_hw_legacy_sleep(slp_typ_a, slp_typ_b)`
(x86_64, unsafe: `_PTS` ran) clears WAK_STS, disables every GPE, clears all
ACPI status (`clear_acpi_status`: PM1 `PM1_STS_ALL_FIXED` and every GPE),
enables the wake GPEs only, then writes PM1 control twice (SLP_TYP, then
SLP_TYP | SLP_EN), as ACPICA does before a sleep state.

`acpi_mask_gpe(number, masked)` is ACPICA's `mask_for_run`: masking clears
the enable bit, and while masked no run-time path (`enable_gpe`,
`acpi_enable_gpe`, `acpi_disable_gpe`, lease claim / release,
`enable_all_runtime_gpes`) writes it, so a claim reads back disabled;
unmasking sets it again when the GPE has a run-time enable. A second mask or
unmask is `Stale` (`AE_BAD_PARAMETER`). `drop_runtime_reference(number)` drops an `acpi_enable_gpe`
reference, else `enable_gpe`'s run-time enable, as ACPICA's single
`runtime_count`. `acpi_clear_gpe` W1C-clears the status bit. `gpe_status`
returns the `ACPI_EVENT_FLAG_*` of `acpi_hw_get_gpe_status` except
`HAS_HANDLER`, `None` outside every valid block.

A GPE is off while it is served (`acpi_ev_gpe_dispatch`, `acpi_ev_finish_gpe`).
`begin_dispatch_irq(block, number, kind)`, from the SCI handler, turns off a GPE
that is latched and on, and returns whether it found it so, that is, whether the
GPE can have raised the SCI. A GPE that is off is left alone.
`finish_dispatch(number, claimed)`, after the method and its notify handlers,
turns it on again if it still has a runtime enable, a reference or a lease.
After `enable_all_wakeup_gpes` it turns only wake GPEs on again, until
`enable_all_runtime_gpes`. `GpeDispatch` is the kind, from `narf_aml::gpe::dispatch_kind`: `Edge`
(`_Exx`) has its status cleared before the method, `Level` (`_Lxx`, a notify
list) after it, and `Raw` (a native handler, the EC's) is cleared at once and
never turned off. A GPE nothing serves loses its runtime enable and stays off
until something enables it again, unless a reference or a lease wants it. While a GPE is served, unmasking it and releasing a lease leave its
enable bit alone. A masked GPE whose enable bit is off keeps its status latched.
`acpi_set_gpe(number, enable)` is ACPICA's `acpi_set_gpe`: a raw handler turns
its GPE off while it polls the device (the EC's, `narf_aml::ec_transaction`).
The references stay, and no other path turns the GPE on meanwhile except a
first reference.

The platform turns every GPE off when it installs the SCI handler
(`disable_all_gpes`, as `acpi_ev_create_gpe_info_blocks`), whatever the firmware
left on. `narf_aml::gpe::update_all_gpes` (`acpi_update_all_gpes`), once the
ACPI drivers are bound, takes one reference for each GPE that has a method, no
native handler and no device that names it in `_PRW`: `enable_method_gpe`,
which keeps an event that is already latched. The platform then looks once for
latched events, since an edge source does not raise its interrupt again. A
native handler ends that reference. The GPE of a device's `_PRW` is enabled by
that device's owner; for a power button, sleep button or lid whose wake GPE has
a method that is `enable_button_gpe` (`acpi_button_probe`). All of it is done
again by the SCI drain task after a run-time table load. ACPICA only registers
the new methods then; its own comment expects the host to enable them.

`narf_acpi::events` holds the `/sys/firmware/acpi/interrupts` counters
(`u32` atomics: per GPE below `num_gpes`, per fixed event, `gpe_all`, SCIs
handled / not handled, `error`), `num_gpes` fixed by `irq_stats_init` from
the FADT blocks (`acpi_ev_gpe_initialize`: `length / 2 * 8` each, GPE1
ignored when it overlaps GPE0), the fixed-event handler bits, and the five
PM1 fixed events: `fixed_event_status` (`acpi_get_event_status`),
`set_fixed_event_enabled` with readback, `clear_fixed_event`, and
`fixed_event_detect_irq`, the SCI's pass — it counts and clears each event
that fired and disables one without a handler. Power / sleep button and RTC
fire on their status bit alone, as NARF's SCI always handled them; the
timer and global lock need status and enable, as in ACPICA.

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

`any_gpe_status_set(skip)` is `acpi_any_gpe_status_set`: whether a GPE other
than `skip` is latched and on. `events::any_fixed_event_status_set()` is
`acpi_any_fixed_event_status_set`, which needs the status and the enable bit of
an event. Suspend-to-idle asks both what raised the SCI, whose handler does not
run then.
