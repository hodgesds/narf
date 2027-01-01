# regulator — Specification

> Status: **v0.1** (Draft).
>
> Provider/consumer regulator framework (issue #1053), modelled
> on Linux's regulator framework (`drivers/regulator/core.c`,
> `include/linux/regulator/consumer.h`) and the devicetree
> regulator bindings (`regulator.yaml`, `fixed-regulator.yaml`).

## 1. Purpose & scope

**Owns:**
- The **provider trait** (`RegulatorProvider`): enable/disable,
  voltage set/query, enabled state.
- The **consumer handle** (`Regulator`): refcounted enable,
  voltage-window requests clipped to board constraints.
- The **phandle/name registry**: providers register under their
  devicetree phandle and supply name; consumers share one
  refcount per rail. Re-registering a live rail is refused.
- The **DT binding decode**: `<supply>-supply` phandle
  resolution per consumer node, `regulator-fixed` registration
  from the tree.
- The **first providers**: `FixedRegulator` (always-on /
  boot-on / GPIO-switched via callback) and `PmicRegulator`
  over the `RegBus` register-bus seam (I2C/SPMI adapters live
  with the bus drivers).

**Does NOT own:**
- PMIC chip drivers or GPIO controllers: they implement
  `RegBus` / supply the switch callback in their own crates.
- SCMI voltage domains (#1051): a provider backend behind the
  same trait, sequenced after this framework.
- DVFS policy / governors (`power/`): they consume rails.

## 2. Assumptions

- Voltages are never invented. A rail reports only what its
  provider states; a consumer whose declared supply has not
  registered defers, and one with no declared supply keeps
  firmware state and says so.
- A GPIO-switched `regulator-fixed` node does not register
  until a GPIO consumer can drive its pin (unless
  `regulator-always-on`): an enable that never reaches the
  hardware is worse than a deferred probe.

## 3. Public interface

- `RegulatorProvider`, `Constraints`, `RegulatorError`
  (`Deferred` = `-EPROBE_DEFER`, `NotFound` = undeclared,
  `BootloaderOwned` = firmware-left-on rail policy forbids
  touching, `Unavailable` = the transport that would carry
  the request does not exist yet; both fail closed and are
  distinct from success).
- `register_provider(phandle, name, provider, constraints)`, whose provider is
  shared memory (`narf_lib::sync::shared_arc`),
  `lookup(phandle)`, `lookup_by_name(name)`,
  `provider_registered(phandle)`.
- `Regulator::{enable, disable, is_enabled, set_voltage_uv,
  set_voltage_exact_uv, voltage_uv}`.
- `FixedRegulator::{new, with_switch}`, `PmicRegulator` +
  `PmicRailDesc` + `RegBus`, `select_step_voltage`.
- `resolve_dt_supply(blob, path, supply)`,
  `enable_dt_supply(blob, path, supply)`,
  `register_dt_fixed_regulators(blob)`,
  `supply_name_from_property`, `dt_supply_phandle`.
- `RegulatorCapType` (`CapKind::Regulator`), `register_initcalls`.

## 4. Invariants

- Provider enable/disable transitions run only on the
  refcount 0→1 / 1→0 edges; `always_on` rails are enabled at
  registration and never disabled.
- Voltage requests are intersected with board constraints
  before the provider is touched; discrete-step selection
  never rounds outside the requested window.
- Unbalanced disable is an error, never an underflow.

## 5. Architecture notes (x86_64, aarch64)

Architecture-independent. DT consumers are the aarch64 board
drivers today; x86 consumers resolve by name or direct handle.

## 6. Dependencies

`narf-lib` (sync), `narf-capabilities`, `narf-firmware-fdt`.

## 7. Stage assignment

Stage 5 (Silicon): embedded/board power sequencing.

## 8. Open questions

- GPIO-framework consumer for `regulator-fixed` `gpio` nodes.
- SCMI voltage-domain provider registration (#1051).
