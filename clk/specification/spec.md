# clk — Specification

> Status: **v0.1** (Draft).
>
> Provider/consumer clock framework (issue #1052), modelled on
> Linux's common clock framework (`drivers/clk/clk.c`,
> `include/linux/clk.h`) and the devicetree clock binding
> (`clock-bindings.txt`, `fixed-clock.txt`).

## 1. Purpose & scope

**Owns:**
- The **provider trait** (`ClockProvider`): rate query/set/round,
  prepare/unprepare, enable/disable, addressed by the
  `#clock-cells` specifier a consumer's `clocks` entry carries.
- The **consumer handle** (`Clock`): separately refcounted
  prepare/enable with `prepare_enable` / `disable_unprepare`
  pairing, rate query/set/round.
- The **phandle registry**: providers register under their
  devicetree phandle; consumers resolve by (phandle, specifier)
  and share refcounts per resolved clock.
- The **DT binding decode**: `clocks` + `clock-names` into
  specifiers, resolution by name or index.
- The **fixed providers**: `FixedClock`, `FixedFactorClock`, and
  `register_dt_fixed_clocks` registering them from the tree.

**Does NOT own:**
- Clock-controller drivers (CPRMAN, SCMI, firmware mailbox):
  they implement `ClockProvider` in their own crates.
- DVFS policy / cpufreq governors (`power/`): they consume
  clocks, they do not define the framework.
- Regulator, reset, and power-domain frameworks (siblings, not
  this crate).

## 2. Assumptions

- Rates are never invented. A provider that cannot state a rate
  returns `ClockError::RateUnknown`; consumers keep
  firmware-programmed settings or defer. (Pi 4 UARTCLK stays
  unresolved until a CPRMAN/firmware provider registers.)
- Provider `prepare`/`unprepare` may sleep. They run under a
  `narf_scheduler::device_lock::SleepingLock` of the clock.
- Provider `enable`/`disable` do not wait. They run under a
  spin lock of the clock that masks interrupts, so a consumer
  may gate a prepared clock in an interrupt handler, also while
  a task prepares it. A provider whose gate is behind firmware
  or in a loadable module moves it in `prepare`/`unprepare`.
- A provider must not re-enter the same `Clock` handle; the
  same call on a parent clock is fine.
- Registration order is not guaranteed: resolution before the
  provider registers is `ClockError::Deferred`
  (`-EPROBE_DEFER`), never a guessed clock.

## 3. Public interface

```rust
pub trait ClockProvider: Send + Sync {
    fn rate(&self, specifier: &[u32]) -> Result<u64, ClockError>;
    fn set_rate(&self, specifier: &[u32], rate_hz: u64)
        -> Result<u64, ClockError>;            // default: Unsupported
    fn round_rate(&self, specifier: &[u32], rate_hz: u64)
        -> Result<u64, ClockError>;            // default: current rate
    fn prepare(&self, specifier: &[u32]) -> Result<(), ClockError>;
    fn unprepare(&self, specifier: &[u32]);
    fn enable(&self, specifier: &[u32]) -> Result<(), ClockError>;
    fn disable(&self, specifier: &[u32]);
    fn is_running(&self, specifier: &[u32]) -> bool; // default: false
}

pub struct Clock; // Clone; clones share refcounts
impl Clock {
    pub fn rate(&self) -> Result<u64, ClockError>;
    pub fn set_rate(&self, rate_hz: u64) -> Result<u64, ClockError>;
    pub fn round_rate(&self, rate_hz: u64) -> Result<u64, ClockError>;
    pub fn prepare(&self) -> Result<(), ClockError>;
    pub fn unprepare(&self);
    pub fn enable(&self) -> Result<(), ClockError>; // needs prepare
    pub fn disable(&self);
    pub fn prepare_enable(&self) -> Result<(), ClockError>;
    pub fn disable_unprepare(&self);
    pub fn disable_unused(&self);
}

// `provider` is shared memory (`narf_lib::sync::shared_arc`).
pub fn register_provider(phandle: u32, provider: Arc<dyn ClockProvider>);
pub fn unregister_provider(phandle: u32);
pub fn lookup(phandle: u32, specifier: &[u32]) -> Result<Clock, ClockError>;

// Clocks without a devicetree (Linux clkdev).
pub fn register_named(name: &'static str, clock: Clock);
pub fn unregister_named(name: &str);
pub fn lookup_named(name: &str) -> Result<Clock, ClockError>;
pub fn disable_unused_named();

pub fn parse_dt_clocks(clocks: &[u8], clock_names: Option<&[u8]>,
    provider_cells: impl Fn(u32) -> Option<u32>)
    -> Result<Vec<DtClockSpecifier>, ClockError>;
pub fn resolve_dt_clock_by_name(specs: &[DtClockSpecifier], name: &str)
    -> Result<Clock, ClockError>;
pub fn register_dt_fixed_clocks(blob: &[u8]) -> usize;
```

## 4. Invariants

- Provider `prepare`/`enable` run only on the refcount 0→1
  transition; `unprepare`/`disable` only on 1→0.
- `enable` without a held `prepare` is `ClockError::NotPrepared`.
- A failed `prepare_enable` leaves no reference behind.
- Unmatched `disable`/`unprepare` are no-ops, never underflows.
- `disable_unused` (Linux `clk_disable_unused`) stops a clock that
  the hardware runs and no consumer holds enabled.
- Re-registering a phandle replaces the provider for new
  resolutions; handles already handed out keep their provider.
- `register_dt_fixed_clocks` registers only enabled nodes with a
  phandle and a stated rate; a fixed-factor node whose parent
  has not registered is skipped, not guessed at.

## 5. Architecture notes (x86_64, aarch64)

Architecture-neutral. On aarch64/DT boards the fixed-clock scan
plus consumer resolution is the boot path; on x86_64 an
ACPI-described firmware clock registers as a `FixedClock` under
the same API. The platform clocks of a Bay Trail or Cherry Trail
(`clk-pmc-atom.c`) are in `power/src/pmc_atom/clocks.rs`, by the names
`pmc_plt_clk_0` to `_5`, `mclk` and `ether_clk`. No boot-stage work: `register_initcalls` is the
force-link hook, providers register from their drivers, and
consumer probes run the fixed-clock scan before resolving.

## 6. Dependencies

`narf-lib` (sync), `narf-scheduler` (`SleepingLock`),
`narf-capabilities` (`CapKind::Clock`),
`narf-firmware-fdt` (tree walk for the fixed-clock scan),
`narf-kernel-test` (smokes).

## 7. Stage assignment

Stage 5 (Silicon): embedded/board bring-up keystone (#1052,
tracker #3565).

## 8. Open questions

- CPRMAN register-level provider for BCM2711 (the Pi 4 consumer
  clocks all point there); until it lands those consumers defer.
- Live mailbox firmware-clock registration, gated on a
  DMA-coherent property buffer allocator.
- SCMI clock protocol backend; clock notifiers / rate-change
  propagation to consumers that cache dividers.
