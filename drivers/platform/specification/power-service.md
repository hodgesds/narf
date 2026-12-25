# Platform power service and SCI wake

<!-- Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
drivers/acpi/ec.c::ec_install_handlers and
drivers/acpi/acpica/evregion.c::acpi_ev_execute_reg_methods for
EC handler installation before scoped _REG connection. -->

## 1. Purpose and scope

Compose actual platform event sources, existing Power authority, device
preparation and the SCI wake path for system sleep.

## 2. Assumptions

Platform initialization owns its explicit Power grant and installs the actual
SCI route. Firmware namespace discovery precedes wake-route resolution.

## 3. Public interface

`ec::init()` installs the actual AML EC port backend and SCI route before
notifying availability with `_REG(EmbeddedControl=3, Connect=1)`. Only present
PNP0C09 controllers whose decoded ports match that backend are admitted.
The controller and scopes owning its EmbeddedControl regions receive one
bounded attempt per install; unrelated address spaces, other controllers and
broad `_INI` execution are excluded. Missing `_REG` is allowed; evaluation
failure is logged and does not fabricate successful telemetry. Repeated EC
initialization returns without reconnecting regions or replacing the EC.
It first turns every GPE off. `ec::enable_gpes()`, the last ACPI initcall,
enables those with a method (`narf_aml::gpe::update_all_gpes`).

The EC's own GPE does not queue work by itself: its interrupt advances the
command in progress, and only `SCI_EVT` has the drain task ask for events, one
query for each (`narf_aml::ec_transaction`).

`power_service::init` delegates its already-issued Power grant to
`power::pci_wake::install_authority`, alongside the existing service action
executor and state providers. Wireless drivers receive no ambient Power grant.

`ec::dispatch_sci` reads real fixed-FADT status and calls the allocation-free
`power::pci_wake::note_gpe_irq` for each observed GPE before its deferred
dispatch. It turns the GPE off until the task has served it, and the handler
reports `IrqStatus::None` when no enabled event was found. Ordinary
EC/AML/subscriber work retains its task-context path; entering a parked CPU does not depend on that task being scheduled.

Platform suspend/freeze service actions schedule the corresponding async
power coordinator with the composition root's existing Invoke authority.
The coordinator runs on the boot CPU, because suspend and freeze take every
other CPU down (`freeze_secondary_cpus`) and S3 resume and the restore of a
hibernation image come back on it.
The coordinator passes S3 or S0Idle to target-aware driver preparation.
Callbacks never call `block_on` recursively from an executor poll.

A successful power-state store acknowledges submission to the service. It
does not claim the machine has suspended or resumed. `last_sleep_request()`
returns an `Arc<SleepRequest>` with its action and `result()`: `None` while queued or
running, `Some(Ok(()))` only after actual successful resume, or
`Some(Err(SuspendError))` for refusal/failure. Each task owns its exact Arc,
so a later request cannot replace the completion seen by an earlier reader.
Failures are also logged to the platform console. Current capability and
whether the state can be entered now (`s3_available` / `s2idle_available`:
supported and armed) are validated before spawn; a refused request
completes immediately with its error and queues no task. The same captured
Invoke capability is rechecked by the coordinator across pending preparation.

## 4. Invariants

Hard-IRQ observation allocates nothing, evaluates no AML and awaits nothing.
Only a currently leased actual GPE can create a PCI device-wake record.
Existing shared GPE handlers and enable bits retain their ownership. Device
prepare failures abort entry and unwind already-prepared drivers.
Test isolation restores only the PM registration surfaces it owns. It drives
the actual spawned coordinator with bounded executor rounds, preserving
scheduler initialization and existing Stage::Late queued tasks.

## 5. Architecture

The current fixed-FADT byte-port SCI path is x86_64. This composition adds
no aarch64 deliverable wake source or production s2idle opt-in.

## 6. Dependencies

Power service/coordinators, scheduler, bus endpoint authority, ACPI FADT and
the existing AML/platform event owners.

## 7. Stage assignment

Stage5 platform sleep integration. Actual board wake remains physical
acceptance work.

## 8. Open questions

Native Root Port PME service, external-GPE blocks, MMIO wake registers and
additional platform wake lines need their own explicit route owners.
