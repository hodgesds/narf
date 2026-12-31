# power — Specification

<!-- Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
drivers/acpi/{battery.c,ac.c} and drivers/power/supply/power_supply_sysfs.c
for real battery/AC data, units, absent/unknown properties and uevents.
The shared snapshot cache and its lifetime are NARF policy. -->

> Status: **v1.0** (Stage 4 design lock). v0.1 outlined
> CPU/device PM + governors; v1.0 locks the tickless idle
> policy, the energy model coupling with `scheduler/`, the
> AML-evaluation posture (no AML), the modern-standby strategy,
> and SCMI integration.

## 1. Purpose & scope

**Owns:**

- **CPU idle** — selection of C-state / WFI variant on idle, exit
  latency accounting, idle-time bookkeeping.
- **Frequency scaling (DVFS)** — P-state / operating-performance-
  point (OPP) selection, governor (latency vs. throughput vs.
  energy-aware), thermal-capped ceiling.
- **Suspend / resume** — S3 mem-suspend (x86_64), platform-equivalent
  on aarch64. Freeze user tasks, quiesce drivers, save state, enter
  low-power, restore.
- **Thermal management** — thermal zone monitoring, throttle
  triggers, emergency shutdown.
- **Runtime power management** — per-device PM states (D0/D1/D2/D3
  on PCIe; driver-specific elsewhere) and quiesce/wake lifecycle.
- **Governor framework** — pluggable policy objects (`governor`
  trait) that decide among C-states / P-states.

**Does NOT own:**

- Per-device power logic — each driver implements its quiesce/wake
  methods. `power/` orchestrates; drivers execute.
- CPU hot-plug mechanics — `scheduler/` §3.5. `power/` uses it.
- Time after suspend (clock fast-forward) — `time/` handles re-sync.

## 2. Assumptions

- `scheduler/` can quiesce CPUs and take them offline per §3.5.
- `time/` can pause / re-synchronise clocks around suspend/resume.
- `arch/` exposes C-state / P-state / thermal primitives.
- `drivers/` framework can iterate devices and call
  `Driver::quiesce` / `resume`.
- `tracing/` can log power transitions (with sufficient budget).

## 3. Public interface

Domain scoping (#4011 S4): the power monitor is declared in the
ACPI domain (key 7); cooling callbacks nest their device domain
(hwmon DRIVER_3, iwlwifi DRIVER_0, ACPI fans/devfreq ACPI) and
critical thermal shutdown nests a FRAME crossing. AML evaluation
nests ACPI whoever called it, with namespace/result allocation on
the shared seam.

`battery::enumerate()` lists every device whose `_HID` is one of
`battery::BATTERY_HIDS` (`PNP0C0A`, and `MSHW0146` for the Surface Go 3),
as Linux `battery_device_ids`; the sysfs bridge, the notify handlers and the
platform battery all enumerate through it.

`battery::BatteryDevice::present()` reads `_STA` bit 4; firmware evaluation
and type failures remain errors. `_BIX`/`_BIF`/`_BST` require integer numeric
fields and a supported power unit; `_BIX` remains first with `_BIF` fallback.
AC `_PSR` likewise requires an integer and preserves evaluation failure.
`AmlError::InterpreterTimeout` (another evaluation held the interpreter)
maps to the same retryable `battery::BatteryError::Timeout` /
`ac::AcError::Timeout` as an EC timeout. Sysfs and the service retain their
last good battery state for either timeout. `ExecutionLimit` remains a
firmware evaluation failure: exhausting an executed method's budget must not
be hidden as mere interpreter contention.
AC carries Linux's `ac_dmi_table` quirks (`ac::quirks`, matched on the
SMBIOS system vendor and product name): the Kodlix GK45 (`ac_only`) reads
on-line without evaluating `_PSR`, and on the ThinkPad e530 an adapter
`Notify` re-reads `_PSR` only after a one-second EC-settle delay, from a
delayed work rather than inside the `_Qxx` that issued the `Notify`.

`battery_quirks::apply` is Linux `acpi_battery_quirks`: after both the info
and `_BST` reads succeed, the sysfs bridge and the power-service snapshot
correct a percentage-reporting battery (last full 100, rate unknown: last full
becomes the design capacity, remaining that percentage of it), the 2010/2011
ThinkPad mAh/mWh unit switch (`LENOVO` + `ThinkPad*` product version and an
SMBIOS type-22 design capacity ten times `_BIX`'s: design, last-full, warning
and remaining rescaled by 10000/design voltage) and a degraded battery whose
remaining capacity overshoots its last-full capacity (clamped). Detection runs
on every reading against the raw firmware values, which the bridge keeps.
The battery DMI table's NEC LZ750/LS entry decodes a `_BIX` without its
revision field (`battery_bix_broken_package`). DMI identity comes from the
boot SMBIOS table (`BatteryQuirkPlatform::boot`).

The power-supply sysfs bridge publishes only enumerated batteries/adapters.
A battery's supply exists only while `_STA` reports the battery installed
(`acpi_battery_update`): every battery notify (and the resume re-read, which
notifies) re-evaluates `_STA` in scheduler context, publishes the supply with
an `add` uevent on insertion, unregisters it (hooks first, then a `remove`
uevent, the class link, the directory and an empty `power_supply` glue
directory) on removal, and changes nothing when `_STA` fails. The `_BTP`
alarm is kept across a removal and programmed again on re-insertion.
Each battery/adapter shares a one-second, reference-counted firmware snapshot;
refresh evaluates AML outside every cache lock, and concurrent readers retain
the preceding owned snapshot while one reader refreshes. Notifications
invalidate the cache and defer `change` uevents to scheduler context. Failed
initial reads are retried lazily; successful battery info selects energy/power
(`power_unit=0`, microWh/microW) or charge/current (`power_unit=1`, microAh/
microA). Unit-specific files appear only after that selection and change when
the reported unit changes. Current and power are unsigned Linux magnitudes.
Unknown ACPI DWORDs, invalid full capacity and absent-battery measurements
return `ENODEV`; evaluation failures return `EIO`. Percent capacity uses a valid
last-full value, then valid design capacity, with rounded division and a 100%
ceiling. Attributes and writable `uevent` use the same snapshot and renderer;
unavailable event properties are omitted. `present`, `_BST` state, chemistry,
and capacity level come from firmware, never fixed healthy readings. Existing
synthetic UUID/store and netlink event handling is retained.

Each battery / AC adapter also gets the platform device its Linux driver
binds (`acpi-battery`, `ac`; `acpi_bus::acpi_platform_device`). Both
supplies are named after their ACPI device's bus id
(`aml::acpi_scan::acpi_device_bid`: the NameSeg less up to two trailing
`_`, e.g. `BAT0`, `ACAD`). The battery supply sits under its ACPI device
(`…/PNP0C0A:00/power_supply/<bid>`, `sysfs_add_battery`), the AC supply
under the platform device (`…/ACPI0003:00/power_supply/<bid>`,
`acpi_ac_probe`), each with `device`, `subsystem` and a
`/sys/class/power_supply/<name>` link; a second supply of a name already in
the class is not registered (`-EEXIST`). A namespace object without a
published ACPI device keeps a parentless class directory. Each
ACPI thermal zone is a parentless thermal class device,
`/sys/devices/virtual/thermal/thermal_zone<N>` linked from
`/sys/class/thermal`, with `type` `acpitz` (`acpi_thermal_register_thermal_zone`);
cooling devices sit beside it as `cooling_device<N>`. The zone gets its
`acpi-thermal` platform device, a `thermal_zone` link in its ACPI device
(`LNXTHERM:<nn>`) and a `device` link back (`acpi_thermal_zone_sysfs_add`).

`power_supply_ext` ports the power_supply extension core
(`power_supply_register_extension` / `_unregister_extension`) and the
`power_supply_sysfs.c` formats for `charge_control_start_threshold`,
`charge_control_end_threshold`, `charge_behaviour`, `charge_types` and
`temp`: an enum reads as its available labels, spaces escaped to `_`, the
active one bracketed (EINVAL when the active value is unavailable); a store
takes a label (exact or `_`-escaped) or a `kstrtol` integer and hands it to
the extension; extension values join the battery's `uevent` with the bare,
unescaped label, and a property whose read fails is left out. A duplicate
extension name or property is EEXIST. `register_battery_sysfs` reports each
published battery supply to `battery_published(name, acpi_path, kobj)`, which creates its
`extensions/` directory and runs the `subscribe_batteries` listeners (the
platform crate's `battery_hook_register` registry);
`battery_unpublished(name)` tells them before dropping the extensions. The
`extensions/<name>` device link is not created: the platform drivers have no
device node to link to.

`driver_pm::DriverPm::access` wraps synchronous device controls with a runtime
usage reference, a nonwaiting resume and last-busy/autosuspend accounting.
Its driver callbacks are synchronous and its bridge ancestors remain active
and forbidden; an ongoing transition returns busy without a nested executor.
System preparation and retirement refuse new control entry. Every return path
releases the usage reference, including a driver error.
The 100 ms idle poll of a registered device runs on any CPU. It marks the time
in which it asks the driver (`polling`) and asks nothing during system sleep;
system preparation closes the gate first and then waits for a look that is
under way, so the poll never reaches a device that is being put down.

`device_pm::unregister_device_pm(name) -> bool` withdraws a device from future
PM fan-outs and drops its retained operations outside the registry lock.
Already-snapshotted callbacks retain their own references; drivers must reject
removed hardware. IGC uses the existing device callbacks for S3/runtime PM and
restores configured wake/PHY/clock/queue state across its transitions.

Synchronous kernel fixtures isolate fan-outs with
`device_pm::__test_isolate_registry() -> TestRegistryGuard`. The guard retains
probe-owned registrations and restores them in order on drop, including early
failure returns; synthetic callbacks cannot replace later hardware-test state.


### 3.1 Idle

`narf_power_core` owns the idle governor, CPU state tables and hardware entry;
`narf_power` re-exports its public policy types and performs ACPI discovery.

```rust
pub struct IdleHints {
    pub cpu: usize,
    pub now_cycles: u64,
    pub next_deadline_cycles: Option<u64>,
}
pub struct IdleContext {
    pub cpu: usize,
    pub deadline_us: u64,
    pub predicted_idle_us: u64,
    pub latency_limit_us: u64,
}
pub struct IdleDecision { pub state: CStateIdx, pub stop_tick: bool }
pub trait IdleGovernor: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn select_idle_state(&self, latency_budget_us: u64,
                         predicted_idle_us: u64) -> CStateIdx;
    fn select(&self, context: &IdleContext, states: &[IdleState]) -> IdleDecision;
    fn reflect(&self, cpu: usize, state: CStateIdx, residency_us: u64);
}
// narf_power_core::executor
pub fn prepare_idle(hints: IdleHints) -> IdlePlan;
pub unsafe fn enter_idle(plan: IdlePlan, wake: &AtomicU32, armed: u32) -> bool;
pub fn reflect_idle(cpu: usize, plan: IdlePlan, elapsed_cycles: u64);
pub fn idle_stats(cpu: usize) -> Option<IdleStats>;
pub fn set_idle_latency_limit(cap: &Cap<Power, Grant>, cpu: usize,
                              limit_us: u64) -> Result<(), PowerError>;
pub fn register_firmware_states(cap: &Cap<Power, Grant>, apic_id: u32,
                                states: &[IdleState]) -> Result<(), PowerError>;
```

Boot installs `MenuGovernor`. Selection combines the next real wheel/budget
deadline, per-CPU EWMA residency (weight 1/8), and a caller-supplied latency
limit. Limits default to unconstrained; history and telemetry are per CPU.
The C1 fallback prevents a short prediction from causing perpetual busy polling.
An explicit zero latency limit or custom C0 recommendation may select polling.

`IdleState` contains `id`, `exit_latency_us`, `target_residency_us`, and a typed
`IdleEntry` (`Poll`, `Halt`, `MwaitIdle`, exact `Mwait { hint }`,
`SystemIo { port, acpi_type }`, or a registered callback). `IdlePlan` exposes
read-only `state()`, `stop_tick()` and `polls()` accessors.

The built-in C1 follows Linux `select_idle_routine`: it is `MwaitIdle` (Linux
`mwait_idle`: MONITOR, then `sti; mwait` with EAX=0/ECX=0) when
`x86::prefer_mwait_c1_over_halt` holds on the CPU — MWAIT enumerated, no
`X86_BUG_MONITOR` (Intel Goldmont, Lunar Lake M) and no AMD erratum-400 C1E
part, and either no MWAIT extensions or at least one C1 sub-state in
CPUID.05H:EDX — else `Halt`. A hypervisor that hides MWAIT (KVM without
`cpu-pm=on`) therefore keeps HLT. A firmware `_CST` C1 still replaces it, as a
cpuidle driver replaces `x86_idle`. MWAIT C1 keeps the LAPIC timer running, so
one-shot/TSC-deadline and ARAT handling are unchanged.

`IdlePlan::polls()` is true for `Poll`, `MwaitIdle` and `Mwait { .. }` unless the
CPU has `X86_BUG_MONITOR` (Linux sets `TIF_POLLING_NRFLAG` across `poll_idle`,
`mwait_idle` and `mwait_idle_with_hints` on the same terms). For a polling plan
`enter_idle` MONITORs the caller's `wake` word, re-reads it, and waits only
while it still holds `armed`, so a store to it ends the idle without an
interrupt; `X86_BUG_CLFLUSH_MONITOR` parts flush the line first. Other plans
ignore `wake` and wait for an interrupt. The scheduler passes its per-CPU idle
word (scheduler §3.1, polling idle). The core revalidates recommendations against this CPU's
supported table, latency and residency constraints. An invalid recommendation
falls back to C1 if allowed, then C0. Registry changes invalidate prepared plans.

`enter_idle` requires the preparing CPU, masked IRQs, no task poll or RCU read
section, no held lock, armed deadlines, and the executor's completed
halted-publish/fence/wake recheck. It returns with IRQs masked. No registry lock
or governor callback spans hardware idle. Residency reflection runs after IRQs
are restored. Governor methods must be bounded, nonblocking and non-reentrant.

`register_cstate(&Cap<Power, Grant>, CState)` remains available. Its callback
must accept and return with IRQs masked and preserve pending interrupt wakeups.
Legacy `select_idle_state()` retains its fixed 1 ms compatibility budget; the
executor uses typed hints. Existing idle-governor install and generation-based
struct-ops detach APIs retain their capability checks. The legacy trait method
is the default adapter for older/BPF governors; core validation still applies.

On aarch64, `psci::register_standby_state(&Cap<Power, Grant>)` publishes the
PSCI standby C-state (id 2, same latency class as HALT: standby resumes like
WFI) once the boot path has negotiated CPU_SUSPEND support through
`arch::psci::init`. Its entry calls `arch::psci::cpu_suspend_standby()`
(power_state 0) and ignores a refused suspend — the CPU simply continues.
The state flows into the executor through the legacy registry like any other
registered C-state; deeper PSCI power-down states are not registered (their
state IDs are implementation-defined per board, §5 aarch64).

The active governor is Arc-backed. Per-CPU caches clone it only when a cold
policy generation changes; steady idle selection takes neither a global slot
lock nor a shared Arc reference-count update. Displaced implementations are
dropped after releasing registry locks. State tables hold at most 16 entries.

Work that a notify handler defers and that evaluates AML (`_CST`, `_STA`,
`_BIF`, `_BTP`) runs in a task with its own stack on any CPU: the interpreter
serves one method at a time and the others sleep.

`cpu_idle::discover(&Cap<Power, Grant>)` evaluates bounded strict AML `_CST`,
matching Processor ProcID or ACPI0007 `_UID` through MADT to hardware APIC ID.
It honors the FADT CST control handshake. Malformed/unsupported firmware leaves
C1 available. Notify 0x81 withdraws the old table and schedules re-evaluation;
stale queued refreshes cannot overwrite newer notifications. Coupled `_CSD`
domains are not entered until a coordination implementation exists. Exact
hardware admission rules are in [CPU power §2](cpu-power.md#2-c-states-idle).

```rust
// narf_power_core::executor
pub fn idle_state_usage(cpu: usize) -> Option<Vec<IdleStateUsage>>; // table + accounting
pub fn set_idle_state_disabled(cap: &Cap<Power, Grant>, cpu: usize, index: usize,
                               disabled: bool) -> Result<(), PowerError>;
pub fn refresh_local_idle_states();
```

Each CPU keeps Linux `cpuidle_state_usage` per table position: `usage`,
`time`, `above`/`below` (`cpuidle_enter_state`'s rules against the enabled
neighbours), `rejected` (a plan dropped at entry because the table changed)
and a user `disable` bit. Non-POLL accounting is done inside
`reflect_idle`'s existing per-CPU lock; a POLL entry (one relax) costs two
cycle-counter reads and owner-only relaxed loads/stores, no locked RMW.
Counters and disable bits follow a state by id across table rebuilds. A
disabled state is never offered to the governor; POLL remains the last
resort. `cpuidle_sysfs` projects this as Linux `drivers/cpuidle/sysfs.c`:
`/sys/devices/system/cpu/cpuidle/{available_governors,current_driver,
current_governor,current_governor_ro}` (`acpi_idle` on x86_64, `none`
elsewhere; `current_governor` switches between `linear-scan` and `menu`) and,
on x86_64, `cpuN/cpuidle/stateK/{name,desc,latency,residency,power,usage,time,
rejected,above,below,disable,default_status}`, registered from a task pinned
to each CPU after it builds its table. On x86_64 the global directory also
carries Linux `acpi_lpit.c`'s `low_power_idle_system_residency_us` (the first
enabled LPIT native entry with a system-memory counter, mapped uncached and
read at its bit width) and `low_power_idle_cpu_residency_us` (the first with
an FFH MSR counter, read with `rdmsr_or_gp` on the reading CPU, masked to its
bit field), each `ticks * 1000000 / frequency` with the frequency from the
entry or `tsc_khz * 1000`, and present only when the LPIT describes it
(`narf_acpi::lpit`).

**aarch64 `psci_idle`.** `psci_idle::discover` (the PostCore `cpu-idle`
initcall) parses each present CPU's `arm,idle-state` nodes as
`cpuidle-psci.c` / `dt_idle_states.c` do (`power-domains` →
`domain-idle-states`, else `cpu-idle-states`; latencies, `min-residency-us`,
`arm,psci-suspend-param` checked with `psci::power_state_is_valid`). It is
all-or-nothing across CPUs. Retention states are published with
`register_firmware_states(cap, mpidr_aff, ..)` as
`IdleEntry::PsciSuspend { power_state }` and entered by PSCI `CPU_SUSPEND`;
a refused call counts as `rejected` and waits in WFI. Power-down
(`loses_context`) and `local-timer-stop` states are validated but not
registered (no `cpu_resume` path, no broadcast clockevent). On aarch64 WFI is
table position 1 with exit latency 1 / residency 1, and
`executor::FIRST_DRIVER_STATE` (1) hides NARF's internal POLL from cpuidle
sysfs and from `above` accounting. POLL is offered to governors only when
the latency limit is below WFI's exit latency, and the last resort is WFI.
`cpuidle_sysfs::current_driver()` is `psci_idle` while any CPU has a
registered state.

### 3.2 DVFS

On x86, `cpu_frequency::start()` installs a read-only procfs frequency
provider, independent of governor availability, and records each online CPU's
CPUID on that CPU. `current_khz(cpu)` reports the CPU's busy frequency over
its last scheduler tick, as Linux `arch_freq_get_on_cpu` does: the CPU base
frequency (CPUID 16h or AMD P0, with calibrated invariant TSC as fallback)
times delta APERF / delta MPERF of that tick. Every CPU reads its own counters
in its tick (`freq_invariance`, `arch_scale_freq_tick`) with interrupts masked
and keeps the counts under a sequence count; readers copy them and never read
MSRs or wait for another CPU. The counts are kept whether or not the scheduler
scales its load by them. No counter is reset and no performance-control
register is written. Missing calibration, zero deltas, counter resets/read
faults and counts older than 20 ms (`MAX_SAMPLE_AGE`, a CPU whose tick
stopped) are unavailable. On APERF/MPERF-capable x86 systems,
`/sys/devices/system/cpu/cpuN/cpufreq/scaling_cur_freq` exposes the same
measurement in kHz and reads empty while unavailable. The pinned HWP
worker records its initial requested and observed IA32_HWP_REQUEST in the
boot log, or reports its initialization or readback error. The sysfs
attribute covers CPUs online at startup.

`freq_invariance::install()` tells the scheduler's load averages how fast each CPU
ran (`narf_scheduler::pelt::set_frequency_hook`). In its tick a CPU reads its own
APERF and MPERF, with interrupts masked, and reports their ratio to that of the
highest frequency (Linux `arch_scale_freq_tick`). That one is the turbo frequency
for four cores on Intel, or the base frequency without turbo (`no_turbo`). On AMD it
is the middle between the nominal and the highest one, from CAP1 or from `_CPC`.
Where this is not known, every CPU counts as at its highest frequency. So it does,
for good, after a read that failed or made no sense; a read that failed also stops
the counts kept for `/proc/cpuinfo`. aarch64 has `freq_scale` for this (below).

On x86 each logical CPU has a directory at `/sys/devices/system/cpu/cpufreq/policyN`.
The `cpuN/cpufreq` symlink resolves to the same directory. It carries
the measured frequency and the Linux cpufreq policy controls, registered by
`sysfs_bridge::register_cpufreq_sysfs()` from the `cpufreq-init` initcall
once a backend is live. The read-only `scaling_driver` reports the backend
detected at boot (`intel_pstate`, `amd-pstate-epp` — NARF's AMD CPPC backend
is Linux's active EPP mode — or `acpi-cpufreq`). `cpuinfo_cur_freq` is the
measured busy frequency; `cpuinfo_transition_latency` is `-1` (unknown).
`scaling_cur_freq` stays owned by the telemetry bridge. A CPU without a
policy reads empty and refuses stores with EINVAL.

**What Intel's HWP tells the scheduler** (`power/src/hybrid_capacity.rs`, Linux
`drivers/cpufreq/intel_pstate.c`). Once every online CPU has its HWP policy or
has failed to set one up, one task ranks those that have one by their highest
performance, from `_CPC` or, without one or when it says 255, from
`IA32_HWP_CAPABILITIES`. A line in the log counts the others. If the values
differ, asym packing is turned on (`sched_set_itmt_support`). On a hybrid part
whose cores have one thread each, the same HWP values become the CPUs'
capacities instead (`hybrid_init_cpu_capacity_scaling`), with `no_turbo` the
guaranteed performance, and each CPU's frequency is measured
against its own highest one (`arch_set_cpu_capacity`). `intel_pstate=no_cas` on
the command line keeps the ranking. When a CPU comes online or the machine wakes
up from sleep, the CPU's governor worker turns HWP on again, reads what the CPU
reaches now, moves the policy's limits to that and writes the request
(`intel_pstate_hwp_reenable`). Then, and when the CPU's capabilities change, a CPU
goes offline or `no_turbo` changes, the capacities of all CPUs are told anew
(`hybrid_update_capacity`); the first two rank the CPUs anew as well.
With the capacities each CPU gets an energy model of its own
(`hybrid_register_perf_domain`): four states at 40, 60, 80 and 100% of its
capacity, at costs that have low-power E cores (those without an L3 cache) fill up
first, E cores from 60% of that on, and P cores last. Tasks are placed by it while
the governor of every CPU is `schedutil`.

**The HWP notification** (`power/src/hwp_notify.rs`). A CPU with
`X86_FEATURE_HWP_NOTIFY` interrupts when its guaranteed performance changes, and
with `X86_FEATURE_HWP_HIGHEST_PERF_CHANGE` when its highest one does
(`intel_pstate_enable_hwp_interrupt`). It is the thermal interrupt (§3.4c), whose
handler asks for it first (`notify_hwp_interrupt`). 10 ms later the CPU's governor
worker takes the capabilities over: `cpuinfo_max_freq`, the policy's limits and the
request, capacity and rank follow (`intel_pstate_notify_work`). It then clears
`IA32_HWP_STATUS`, before which the CPU does not interrupt again. The interrupt is
off while the machine sleeps and while the CPU is offline.

**A CPU goes offline** (`cpufreq_offline`, `cpufreq_online`; a step of
`narf_scheduler::cpu_hotplug`). Before it stops, a CPU with an HWP policy asks for
its lowest performance with the EPP that saves most, so that it does not hold up
the other thread of its core (`intel_pstate_hwp_offline`), and its capacity goes
back to the default. On amd-pstate the BIOS's minimum goes back into the request.
The policy keeps its settings, and its files fail with EBUSY until the CPU is
back. Then the CPU's governor worker, which ran nowhere meanwhile, restores the
policy as after a system sleep.

**`hwp_dynamic_boost`** (`power/src/hwp_boost.rs`, under
`/sys/devices/system/cpu/intel_pstate/`, 0 or 1). While it is 1, a CPU on which
two waits for I/O end within two ticks gets a higher minimum in its HWP request:
half way to the guaranteed performance, then that, then the maximum
(`intel_pstate_hwp_boost_up`). The minimum goes back at the first tick after 3 ms
without one. Not under the `performance` and `userspace` policies. It is 1 at boot
where the FADT says enterprise or performance server.

**cpufreq on aarch64** (`power/src/cpufreq_policy.rs`, Linux
`drivers/cpufreq/cpufreq.c`). These drivers are told a frequency, and the CPUs that
change theirs together share a policy.

```rust
pub trait Driver { fn name(&self) -> &'static str; fn flags(&self) -> Flags;
    fn init(&self, cpu: u32) -> Result<Setup, CpuFreqError>; }
pub struct Setup { cpus: CpuMask, table: Vec<Frequency>, range: (u32, u32), transition_latency_ns: u32,
    transition_delay_us: u32, any_cpu: bool, fast_switch: bool, suspend_khz: u32, boost: bool, ops: Box<dyn PolicyOps> }
pub trait PolicyOps { get, target, fast_switch, highest, online, offline, register_energy_model, created, attributes }
/// `cpufreq_register_driver`. `Exists` if another one was first.
pub fn register_driver(driver: Arc<dyn Driver>) -> Result<(), CpuFreqError>;
/// All drivers that come with the kernel had their chance.
pub fn start() -> bool;
pub fn policy(cpu: u32) -> Option<Arc<CpuPolicy>>;  pub fn driver_name() -> Option<&'static str>;
impl CpuPolicy { pub fn set_driver_max(&self, khz: u32); }     // any context
pub fn set_thermal_limit_permille(permille: u16);
```

| Driver | Machines | Sets the frequency | Registers |
|--------|----------|--------------------|-----------|
| `scmi` (`drivers/platform/src/scmi_cpufreq.rs`) | the CPUs are in performance domains of SCMI firmware | a message, or a fast channel, which schedutil uses straight from the scheduler | when the SCMI node binds (`Stage::Device`) |
| `cpufreq-dt` (`drivers/platform/src/cpufreq_dt.rs`) | operating points in the devicetree, or a Raspberry Pi | the clock of the CPU (`narf_clk`) and its supply (`narf_regulator`), the voltage first on the way up | `Stage::Late` |
| `cppc_cpufreq` (`power/src/cppc_cpufreq.rs`) | ACPI with a `_CPC` for every CPU | the desired performance, in memory or in a PCC subspace of the types 0 to 3 | `Stage::Late`, after `cpufreq-dt` |

The first driver that registers gets the CPUs. The initcall `cpufreq` (`Stage::Late`)
then makes the policies. A clock that a module registers later still brings
`cpufreq-dt`, which looks again after each walk of the devicetree.
`cpufreq.off=1` on the command line leaves the machine without cpufreq. Without a
driver there is no policy, no task and no hook, and `cpufreq/` stays empty.

- *Limits.* A policy keeps between `scaling_min_freq` and `scaling_max_freq` of the
  user, below what the driver allows (a limit notification of SCMI firmware) and
  below what passive cooling leaves. The scheduler counts what the limit takes as
  lost capacity (`narf_scheduler::cpu_capacity::set_cpu_limit`, Linux
  `cpufreq_update_pressure`).
- *Governors.* `schedutil` is the default one. The scheduler calls it as the
  utilisation of a CPU may have changed (`narf_scheduler::cpufreq`, `scheduler/`
  §3.2). Not sooner than `rate_limit_us` after its last change it takes the CPU of
  the policy that needs most (`sugov_next_freq_shared`), and has a driver with
  `fast_switch` change the frequency there and then, or else the policy's task.
  A hint of the scheduling policy (`FreqHint`) takes the place of the load.
  `ondemand` and `conservative` sample how long the CPUs were idle, in the policy's
  task. `userspace`, `performance` and `powersave` are there too.
  `cpufreq.default_governor=` names another default.
- *Files.* `/sys/devices/system/cpu/cpufreq/policy<N>/` has Linux's names, with
  `stats/`, `boost`, and the tunables of the governor. Those are in
  `cpufreq/<governor>/` for all policies, or in the directory of each policy with
  `scmi` and on one machine with `cpufreq-dt` (`CPUFREQ_HAVE_GOVERNOR_PER_POLICY`).
  `cpufreq/boost` allows the frequencies above the sustained one, and leaves
  `scaling_max_freq` as the user has set it. The files of a policy without an online
  CPU fail with EBUSY.
- *`cppc_cpufreq`.* The limits of the policy go to the minimum and maximum
  performance registers with each change, and as `auto_select` has the CPU choose its
  performance itself. `scaling_min_freq` starts with the lowest performance that is
  efficient, not the lowest one. `perf_limited` shows whether something kept the CPU
  slower than it was to be, and `3` written there clears it. The driver turns CPPC on
  where a CPU has a register for that. A `_CPC` counts only if its registers can be
  used as it describes them (`power/src/cppc_acpi/layout.rs`): each in whole accesses
  at an aligned address, both limits or none, and none that is written where another
  register of any CPU has its bits. An optional register that fails this counts as not
  there. I/O ports are not used.
- *Hotplug and sleep.* The governor stops while the CPUs of the policy change. When
  the last one goes the driver is told, and the policy keeps its governor and
  limits. Before the devices go to sleep all governors stop, and the frequency goes
  to that of `opp-suspend`. A governor that is chosen from then on starts as the
  machine wakes up.
- *Locks.* `CpuPolicy::state` is a sleeping mutex (`policy->rwsem`), and the driver
  is called under it. A governor that changes the frequency from the scheduler has
  a spinlock of its own that masks interrupts. The driver then writes one register
  or one word of shared memory, and sends no message.

**How fast an aarch64 CPU runs** (`power/src/freq_scale.rs`, Linux
`drivers/base/arch_topology.c`, `arch/arm64/kernel/topology.c`). The load averages
count time by the frequency that the CPU had. Its activity monitors tell it (the
fixed counters of `FEAT_AMU` for core and constant cycles, read in the CPU's tick
and as it goes idle, but not on CPUs where an erratum has one of them count
wrongly), or the feedback counters of the CPPC, or else the frequency
that the driver has set. Feedback counters in a PCC subspace take a command in a
task for each tick and are used only with `cppc_cpufreq.fie_disabled=0`. No event
counter of the PMU is used. `cpuinfo_avg_freq` shows what the activity monitors
say. The capacities of a devicetree belong to the highest frequency of each CPU:
that is the rate of its clock until all CPUs have a policy.

**The energy model of the CPUs** (`power/src/energy_model.rs`, Linux
`kernel/power/energy_model.c`).

```rust
pub struct Source<'a> { nr_states, active_power: &dyn Fn(khz) -> Option<ActivePower>,
    get_cost: Option<&dyn Fn(khz) -> Option<u64>>, microwatts: bool, set_inefficient: Option<SetInefficient> }
pub fn register_perf_domain(cpu: u32, cpus: &CpuMask, source: &Source<'_>) -> Result<(), EmError>;
pub fn register_perf_domain_no_update(..) -> Result<(), EmError>;       // em_dev_register_pd_no_update
pub fn compute_perf_domain_costs(states: &mut [PerfState]) -> Result<(), EmError>;
pub fn update_perf_domain(cpu: u32, states: TcbVec<PerfState>) -> Result<(), EmError>;
pub fn adjust_cpu_capacity(cpu: u32);  pub fn check_capacity_update();
pub fn update_chip_binning(cpu: u32, power_of: &dyn Fn(khz) -> Option<ActivePower>) -> Result<(), EmError>;
pub fn update_performance_limits(cpu: u32, min_khz: u64, max_khz: u64) -> Result<(), EmError>;
pub fn registered(cpu: u32) -> bool;  pub fn perf_domain(cpu: u32) -> Option<PerfDomain>;
```

A source registers the CPUs that change their frequency together, all of one
capacity, and gives the frequency and power of each state, in microwatts. The
performance of a state is linear in its frequency, and its cost is ten times its
power by its performance. A state that costs no less than a faster one is
inefficient, and is left out if the cpufreq driver leaves it out as well. A
source without power gives costs instead (an artificial model). Every change
goes to the scheduler (`narf_scheduler::energy`, `scheduler/` §3.2). Only CPUs have
a model, no devfreq devices.

| Source | Linux | When |
|--------|-------|------|
| Intel hybrid parts (`hybrid_capacity.rs`) | `hybrid_register_perf_domain` | with the capacities |
| Devicetree operating points (`energy_model/opp.rs`) | `dev_pm_opp_of_register_em` | with a policy of `cpufreq-dt` |
| ACPI `_CPC`, `_PSD` and the MADT's efficiency classes (`energy_model/cppc.rs`) | `cppc_cpufreq_register_em` | with a policy of `cppc_cpufreq` |
| SCMI performance domains (`cpufreq_scmi_admission.rs`) | `scmi_cpufreq_register_em` | with a policy of `scmi` |

With SCMI the devicetree says which domain a CPU is in (`clocks`, or
`power-domains` with the name `perf`), and an `opp-shared` table can join domains;
the firmware gives the levels, their power and its unit, without which there is no
model.

The power of an operating point is its `opp-microwatt`, or
`dynamic-power-coefficient * V^2 * f`. On a machine with ACPI the `_CPC` gives the
capacities too (`topology_init_cpu_capacity_cppc`), from integers, memory or a PCC
subspace (`power/src/cppc_acpi.rs`). Where the highest performance of a `_CPC` rounds
to more than its highest step, for which Linux looks without an end, it is taken as
that step.

`/sys/kernel/debug/energy_model/cpu<N>/` has `cpus`, `flags`, `id` and for each
state `ps:<kHz>/{frequency,power,cost,performance,inefficient}`. The generic
netlink family `dev-energymodel` (`kernel/power/em_netlink.c`, id 0x1D, resolved by
name) answers `GET_PERF_DOMAINS` and `GET_PERF_TABLE`, and tells its group `event`
of new and changed domains. `kernel.sched_energy_aware` is described in
`filesystem/` §3.13.

On `amd-pstate-epp` the files are those of Linux's `setpolicy` driver
(`cpufreq.c`, `amd-pstate.c`; see "amd-pstate (active mode)" below):
`scaling_available_governors` is `performance powersave`, and
`scaling_governor` takes those two names, in any case
(`cpufreq_parse_policy`), and EINVAL for any other. `cpuinfo_min_freq` /
`cpuinfo_max_freq` are `policy->cpuinfo`. `scaling_min_freq` /
`scaling_max_freq` read `policy->min` / `policy->max`; a store is the
policy's frequency request (`freq_qos_update_request`), which stays with the
policy across governor changes and is clamped into the cpuinfo range and
below the maximum rather than refused; a value that does not fit an `s32`
is EINVAL. `energy_performance_preference` takes a number 0–255, written as
it is and read back as a number, or `default` (the policy's default EPP,
which reads back as `default`), `performance`, `balance_performance`,
`balance_power`, `power`; `custom` and unknown names are EINVAL, and any
write under the `performance` policy is EBUSY. `energy_performance_available_preferences` lists `performance`
under the performance policy and otherwise `default performance
balance_performance balance_power power custom`. `scaling_setspeed` reads
`<unsupported>` and refuses writes: there is no governor. A store is
applied on the policy's CPU before it returns, and a failed MSR write is
EIO.

On the governor backends (`intel_pstate`, `acpi-cpufreq`)
`scaling_governor` takes `performance`, `schedutil` (NARF's Balanced),
`powersave`, `userspace`; there is no `balanced` alias, and
`scaling_available_governors` lists all four. `cpuinfo_min_freq` /
`cpuinfo_max_freq` are the hardware limits in kHz (Linux
`cppc_perf_to_khz`, linear in perf anchored on the nominal frequency).
`scaling_min_freq` / `scaling_max_freq` set the policy window one bound at
a time, each clamped to the hardware range, an inverted window refused.
`energy_performance_preference` and
`energy_performance_available_preferences` exist only on HWP and take
`default`, `performance`, `balance_performance`, `balance_power`, `power`.
A store returns EINVAL for an unknown name, unparseable input or an
inverted window. Unlike the `CpuOpKind::SetGovernor` / `SetEpp`
syscalls, which require the caller to run on the target CPU, a sysfs
store accepts any CPU: a remote CPU's slot is mutated under the slot
lock and its governor worker is kicked, so the change applies on the
worker's next tick. On HWP the `userspace` governor accepts a target in kHz
through `scaling_setspeed`. The policy retains the requested value while the
owning CPU clamps its hardware request to the frequency window and thermal
ceiling. Switching governors discards the target. Other governors report
`<unsupported>` and reject target writes with EINVAL. The ACPI P-state
fallback has no hardware target setter. Omitted as remainders:
`scaling_available_frequencies` (continuous perf range, no frequency
table), `cpuinfo_avg_freq` / `bios_limit` (no backing), and the `apply_freq_range`
syscall stub, which is still unwired.

With the `amd-pstate` backend, `cpufreq_extra` adds Linux
`amd-pstate.c`'s files once the driver has read every online CPU's
`MSR_AMD_CPPC_CAP1` (`amd_pstate::register_driver` → `note_cap1_of`;
sysfs readers never read MSRs):
`/sys/devices/system/cpu/amd_pstate/status` (read-only `active`: NARF
always runs autonomous EPP selection, so `scaling_driver` reads
`amd-pstate-epp`) and `prefcore` (`amd_detect_prefcore`: two online CPUs with
different CAP1 highest perf; the ranking is `amd_pstate::prefcore_ranking`,
and the scheduler uses it as the core priority — see **Preferred cores and
the scheduler** below),
and per policy `amd_pstate_{max_freq,lowest_nonlinear_freq,highest_perf}`
plus, with preferred cores, `amd_pstate_{prefcore_ranking,hw_prefcore}`.
`amd_pstate_highest_perf` follows `amd_get_effective_highest_perf`: the
first online CPU whose CAP1 is known gives the numerator without
preferred cores (a CPU whose CAP1 read fails has no policy but does not
fail the driver), else 196 on
family 19h models 70h–7Fh and on Zen 5 performance cores of
heterogeneous parts, the CPU's own value on other heterogeneous cores,
and 166 otherwise. `amd_pstate_max_freq` and `cpuinfo_max_freq` are
`amd_pstate_init_freq`'s `max_freq`: the Zen 6 heterogeneous table
(`amd_get_max_frequency`), else `perf_to_freq` of that numerator. Like the
other amd-pstate frequencies (`cpuinfo_min_freq`,
`amd_pstate_lowest_nonlinear_freq`), it rounds up. An unrestricted
`scaling_max_freq` reads as `cpuinfo_max_freq`. The files show the
driver's own policy values (`cpudata->max_freq`, `lowest_nonlinear_freq`,
`perf.highest_perf`, `prefcore_ranking`), and the CPPC request's max perf
is that numerator on every core, never CAP1's highest perf.
Each CPU with a valid `_CPC` gets `cpuN/acpi_cppc/{highest,nominal,lowest,
lowest_nonlinear,guaranteed,reference}_perf` and `{lowest,nominal}_freq`
(`cppc_get_perf_caps`, integer entries and FFH fields of CAP1; a table
naming other registers registers nothing). `acpi_cppc/feedback_ctrs`
(`ref:%llu del:%llu`) and `wraparound_time` follow `cppc_get_perf_ctrs`.
Each read samples the delivered and reference counters on the policy's CPU
(FFH fields via `narf_arch::x86_64::msr::rdmsr_safe_on_cpu`, integers as
they are). An unsupported wraparound register reads all ones, and a zero
counter is `-EFAULT`. Counters in PCC, memory or I/O space are not read, and
those files are then left out. Not offered: `stats/` (no frequency-table
transitions).

The ranking is also the scheduler's core priority. `cpu_init` passes each
CPU's ranking to `narf_scheduler::sched_set_itmt_core_prio(prio, cpu)`
(Linux `amd_pstate_init_prefcore`) when prefcore is detected, and the
driver calls `narf_scheduler::sched_set_itmt_support()` once every online
CPU has reported (Linux `amd_pstate_register_driver`). A ranking that
changes at run time is re-set the same way by `update_limits` (Linux
`amd_pstate_update_limits`, run from the ACPI highest-perf-changed
notification); there is no separate update call, the scheduler reading
priorities on demand at the next balance pass (`scheduler/` §3.3).

`cpufreq_boost` covers core performance boost. The files exist as the
backend's Linux driver defines them. amd-pstate-epp and acpi-cpufreq (the
latter with CPB or IDA) have `cpufreq/boost` and `policyN/boost`. intel_pstate
has `intel_pstate/{status,no_turbo,hwp_dynamic_boost}` and no `boost`. `boost` follows
`cpufreq.c`: `show_boost` is the driver's flag, and `store_boost` is
`kstrtobool` plus `cpufreq_boost_trigger_state` (every supporting policy,
stopping at the first failure; with none it is `-EOPNOTSUPP`, then `EINVAL`).
`store_local_boost` is `EINVAL` while the driver's boost is off or the policy
lacks support. A policy's boost state is set up when the policy comes up
(`cpufreq_online`): `policy_online` for amd-pstate, `cpu_online` from the
CPU's worker on the other backends. amd-pstate's support is
`X86_FEATURE_CPB` with HWCR `CPB_DIS` clear on the policy's CPU
(`amd_pstate_init_boost_support`), and its `set_boost` sets
`cpuinfo.max_freq` to the nominal frequency, or back to the maximum, and
refreshes the policy's limits (`amd_pstate_set_boost`): the frequency
requests are kept, `scaling_max_freq` and the request's max perf follow the
bound, and no MSR but the request is written. acpi-cpufreq's
`set_boost` toggles HWCR `CPB_DIS` / `MISC_ENABLE` `TURBO_DISABLE` on the
policy's CPU through `narf_lib::smp_call::call_on_cpu`. `no_turbo` starts as
the BIOS turbo-disable bit and caps every online CPU while set; clearing it
with turbo disabled by the BIOS is `EPERM`.

```rust
pub struct Opp { pub freq_khz: u32, pub voltage_uv: u32 }

pub fn set_cpu_governor(g: impl Governor);
pub fn current_opp(cpu: CpuId) -> Opp;
pub fn request_min_freq(cpu: CpuId, khz: u32, cap: &Cap<FreqHint, Set>);

pub enum Policy { Performance, Balanced, Powersave, Userspace }
// CpuFreqError adds InvalidPolicy (a policy the backend does not have),
// Busy (amd-pstate EPP write under performance) and Unsupported.
pub fn set_policy_current(policy: Policy) -> Result<(), CpuFreqError>;
pub fn set_epp_current(epp: u8) -> Result<(), CpuFreqError>;
pub fn current_perf(cpu: CpuId) -> Option<PerfState>;

// Linux sysfs control surface (any-CPU setters; see above).
pub fn policy_linux_name(policy: Policy) -> &'static str;
pub fn policy_from_linux_name(name: &str) -> Option<Policy>;
pub fn epp_linux_name(epp: u8) -> Option<&'static str>;
pub fn epp_from_linux_name(name: &str) -> Option<u8>;
pub fn scaling_driver_name() -> Option<&'static str>;
pub fn perf_to_khz(perf: u8, nominal_perf: u8, nominal_freq_khz: u64) -> u64;
pub fn khz_to_perf(khz: u64, nominal_perf: u8, nominal_freq_khz: u64) -> u8;
pub fn cpuinfo_khz_range(cpu: CpuId) -> Option<(u64, u64)>;
pub fn window_khz(cpu: CpuId) -> Option<(u64, u64)>;
pub(crate) fn set_turbo_cap(cpu: CpuId, capped: bool) -> Result<(), CpuFreqError>;
pub fn cpufreq_boost::{trigger_state(bool), set_local_boost(cpu, bool), store_no_turbo(&[u8])};
pub fn set_policy(cpu: CpuId, policy: Policy) -> Result<(), CpuFreqError>;
pub fn set_epp(cpu: CpuId, epp: u8) -> Result<(), CpuFreqError>;
pub fn set_window(cpu: CpuId, min_perf: u8, max_perf: u8) -> Result<(), CpuFreqError>;
    // HWP / _PSS only; Unsupported on amd-pstate.
pub fn kick_cpu(cpu: CpuId);

// The policy files' handlers, per backend as described above.
pub fn available_governors() -> &'static str;
pub fn store_governor(cpu: CpuId, name: &str) -> Result<(), CpuFreqError>;
pub fn store_scaling_min_khz(cpu: CpuId, khz: u64) -> Result<(), CpuFreqError>;
pub fn store_scaling_max_khz(cpu: CpuId, khz: u64) -> Result<(), CpuFreqError>;
pub fn show_epp(cpu: CpuId) -> Result<String, CpuFreqError>;
pub fn store_epp(cpu: CpuId, text: &str) -> Result<(), CpuFreqError>;
pub fn available_epp_preferences(cpu: CpuId) -> &'static str;

// Thermal limit (processor passive cooling, §3.4), in permille:
// 1000 = uncapped. amd-pstate: a share of cpuinfo.max_freq, applied as
// a maximum-frequency request on every policy at once. HWP / _PSS: a
// share of each CPU's policy window (0 = window floor), picked up by
// the worker.
pub fn set_thermal_limit_permille(permille: u16);
pub fn thermal_limit_permille() -> u16;
pub fn processor_passive_cooling(level: u8);   // 0 = none, 255 = maximum

// amd-pstate in active mode (power/src/amd_pstate.rs).
pub mod amd_pstate {
    pub struct Perf { highest_perf, nominal_perf, lowest_nonlinear_perf,
                      lowest_perf, min_limit_perf, max_limit_perf,
                      bios_min_perf }             // union perf_cached
    impl Perf {
        pub fn freq_to_perf(&self, nominal_freq: u32, freq: u32) -> u8;
        pub fn perf_to_freq(&self, nominal_freq: u32, perf: u8) -> u32;
    }
    pub struct Limits { min, max, cpuinfo_min, cpuinfo_max, nominal,
                        max_freq, lowest_nonlinear }   // kHz
    pub fn pm_profile_performance(preferred_profile: u8) -> bool;
    pub fn register_driver() -> Result<usize, CpuFreqError>;
    pub fn register_system_pm();
    pub fn register_processor_notify();
    pub fn set_policy(cpu: u32, policy: Policy) -> Result<(), CpuFreqError>;
    pub fn set_min_freq(cpu: u32, khz: u32) -> Result<(), CpuFreqError>;
    pub fn set_max_freq(cpu: u32, khz: u32) -> Result<(), CpuFreqError>;
    pub fn set_epp(cpu: u32, epp: u8, raw: bool) -> Result<(), CpuFreqError>;
    pub fn set_boost(cpu: u32, on: bool) -> Result<(), CpuFreqError>;
    pub fn refresh_limits(cpu: u32) -> Result<(), CpuFreqError>;
    pub fn refresh_all_limits();
    pub fn suspend(cpu: u32) -> Result<(), CpuFreqError>;
    pub fn resume(cpu: u32) -> Result<(), CpuFreqError>;
    pub fn update_limits(cpu: u32) -> Result<Option<(u8, u8)>, CpuFreqError>;
    // Lock-free; the per-CPU preferred-core ranking (CAP1 highest perf),
    // apart from the performance scale's highest_perf.
    pub fn prefcore_ranking(cpu: usize) -> Option<u8>;
    pub fn hw_prefcore(cpu: usize) -> bool;
    pub fn limits(cpu: u32) -> Option<Limits>;
    pub fn perf(cpu: u32) -> Option<Perf>;
    pub fn policy(cpu: u32) -> Option<Policy>;
    pub fn cppc_req_cached(cpu: u32) -> Option<u64>;
    pub fn epp(cpu: u32) -> Option<(u8, bool)>;
    pub fn epp_default(cpu: u32) -> Option<u8>;
    pub fn boost_supported(cpu: u32) -> bool;
    pub fn boost_capped(cpu: u32) -> bool;
}

pub trait Governor {
    fn tick(&mut self, load: LoadSnapshot) -> Opp;
    fn name(&self) -> &'static str;
}
```

Built-in governors: `Performance`, `Powersave`, `EnergyAware`
(scheduler-informed). Pluggability is opt-in via `Cap<Governor, Install>`.

Processor passive cooling (ACPI 6.5 §11.3) reaches cpufreq through
`processor_passive_cooling(level)`, Linux's "Processor" cooling device
(`drivers/acpi/processor_thermal.c`). Its caller is the ACPI thermal
bridge (§3.4), with the highest level the zones bound to processors ask
for; it is not a member of the generic cooling registry. The level maps
linearly onto a ceiling in permille (level 0 → 1000 uncapped, level
255 → 0). On amd-pstate the ceiling is a maximum-frequency request of
`cpuinfo.max_freq × permille / 1000` on every policy
(`cpufreq_update_thermal_limit`), aggregated with `scaling_max_freq` as the lower
of the two and applied on each policy's CPU when it changes; every CPU gets
the same bound. On HWP and `_PSS` it is a share of each CPU's policy
window: it binds both the tick's target computation and the max field of
the HWP request, so autonomous hardware selection is capped as well, and a
previously written desired above a newly tightened ceiling is rewritten
even when the new target sits inside the hysteresis band.

#### amd-pstate (active mode)

`power/src/amd_pstate.rs` is Linux's `amd_pstate_epp_driver` with the part
of the cpufreq core a `setpolicy` driver runs under (`amd-pstate.c` as of
e4e9b7b38d5d, `cpufreq.c` as of cb30bf881c5b). There is one policy per
logical CPU. Nothing samples load and nothing runs periodically: there is
no worker and no scheduler hook, and the request changes only when the
policy does.

- **Bring-up** (`cpufreq-init` → `cpufreq::enable` → `register_driver`,
  `amd_pstate_epp_cpu_init` per online CPU, every MSR access on that CPU
  through `rdmsr_safe_on_cpu` / `wrmsr_safe_on_cpu`): `MSR_AMD_PERF_CTL`
  reset, CAP1 and the BIOS request read, `MSR_AMD_CPPC_ENABLE` written, the
  default EPP and the first request written. The `cpu-pstate` initcall only
  probes CAP1 on the boot CPU; it writes nothing. A CPU whose bring-up
  fails is logged and has no policy; with no policy at all `enable` fails.
  A CPU whose CAP1 read fails is skipped outright: the numerator comes
  from the first online CPU whose CAP1 is known, so one bad CPU does not
  fail the driver. The system-sleep hook and the processor-notification
  handler register here too, so a successful bring-up always has them.
- **Performance scale.** `perf.highest_perf` is the boost-ratio numerator
  (`amd_get_boost_ratio_numerator`: 166 on a preferred-core desktop part),
  the same on every core. CAP1's highest-perf field is a per-core ranking
  on such parts; it is kept as `prefcore_ranking(cpu)` and never enters a
  request. `freq_to_perf` and `perf_to_freq` both round up, as Linux's do.
- **Frequencies.** `nominal_freq` is `_CPC`'s (NARF's measured base
  frequency when `_CPC` has none, where Linux fails the CPU); `max_freq`
  is `perf_to_freq(highest_perf)` or the model table's;
  `cpuinfo.min_freq` is `perf_to_freq(lowest_perf)`. `amd_pstate_init_freq`'s
  validity checks apply.
- **Limits** (`cpufreq_set_policy`, `amd_pstate_verify`,
  `amd_pstate_update_min_max_limit`). `policy->max` is the lowest of the
  `scaling_max_freq` request, the processor cooling bound and
  `cpuinfo.max_freq`. `policy->min` is the `scaling_min_freq` request or,
  without one, the BIOS's minimum (`bios_min_perf`, the request's min field
  when the BIOS left the rest of the request zero) or the lowest nonlinear
  frequency. The request's max perf is `freq_to_perf(policy->max)`; its min
  perf is `freq_to_perf(policy->min)`, or under the performance policy
  `min(nominal_perf, max_limit_perf)`. Without boost support the request's
  max perf is capped at the nominal perf (`amd_pstate_update`).
- **Policies.** `performance` and `powersave` only. Both keep the whole
  range, boost included; they differ in the minimum and the EPP. The
  request is `(min_limit_perf, desired 0, max_limit_perf, EPP)` with EPP 0
  under performance and the cached request's EPP otherwise
  (`amd_pstate_epp_update_limit`). A request equal to the cached one is not
  written; the cache follows a successful write only.
- **Default** (`amd_pstate_epp_cpu_init`): by the FADT's preferred PM
  profile (`narf_acpi::fadt_pm().preferred_pm_profile`) and AC state
  (`ac::online_state`, ACPI0003 `_PSR`). A server profile or an
  undefined one starts as `performance` with the firmware's EPP as
  the default EPP. Every other profile (desktop, mobile, ...) is
  AC-aware (Daniel, 2026-12-11; stock Linux defaults these to
  `powersave` regardless of AC state): `performance` (EPP 0) on AC
  and when no AC adapter can be read (the desktop case), `powersave`
  with EPP `balance_performance` (0x80) only positively on battery.
  AC plug/unplug (`ac::subscribe`) moves the default live until the
  user sets a governor or a non-default EPP explicitly; writing EPP
  `default` re-arms it, and `default` stands for the current power
  source's default EPP (`epp_default_ac` / `epp_default_dc`).
- **Boost**: see `cpufreq_boost` above.
- **System sleep** (`system_pm` hook `amd-pstate`): `amd_pstate_suspend`
  puts the BIOS's minimum back into each request; resume enables CPPC and
  rewrites each policy's request on its CPU, after re-reading the request
  MSR into the cache so a firmware-reset register is not mistaken for the
  cached value. A limit refresh on a suspended policy aggregates the new
  limits but leaves the suspend request in the MSR; resume writes them.
- **Locking.** One `IrqSafeSpinLock` per policy (Linux `policy->rwsem`),
  held across the MSR write on the policy's CPU; policies never wait on
  each other, and no global lock is on the request path. The ranking and
  `hw_prefcore` are atomics.
- **Preferred cores and the scheduler.** The driver hands the ranking to
  the scheduler at the three places Linux does, marked `ITMT:` in the
  source: `cpu_init_locked` (`amd_pstate_init_prefcore`) passes each CPU's
  ranking to `narf_scheduler::sched_set_itmt_core_prio` when the part has
  preferred cores; `register_driver` (`amd_pstate_register_driver`) calls
  `narf_scheduler::sched_set_itmt_support()` once every CPU is
  initialised; `update_limits` (`amd_pstate_update_limits`) re-sets the
  prio when the ranking changes. The scheduler's asym packing then keeps a
  task on the best ranked idle core. The ranking is re-read in
  `update_limits`, which the ACPI processor highest-perf-changed
  notification (0x85, `acpi_processor_notify` → `cpufreq_update_limits`)
  runs for the notified processor's CPU; a ranking change also updates the
  recorded CAP1, so detection and the numerator read the new value.
  `register_processor_notify` installs the handler on every processor
  object. The scheduler calls land once the ITMT API
  (`sched_set_itmt_core_prio(prio: i32, cpu: u32)`,
  `sched_set_itmt_support()`, from `claude/sched-idle-core-prefcore`) is on
  main; there is no separate update call — re-setting the prio is the
  update, the scheduler reading priorities on demand at the next balance
  pass.
- **Not ported:** passive and guided modes and the `amd_pstate/status`
  switch, the shared-memory backend, the platform profile,
  `MSR_AMD_CPPC_REQ2` floor performance, a `cpufreq.default_governor`
  override, and re-programming a CPU brought up after boot (no CPU-online
  notifier).

The NARF `Governor::Balanced` / `Userspace` syscall values are refused on
amd-pstate (`InvalidPolicy`).

On the governor backends (Intel HWP and the `_PSS` fallback), `Performance`
is the default CPU frequency policy. Each online CPU
programs its own request MSR from its pinned worker. Intel HWP starts in
autonomous mode (`desired_perf = 0`) on each CPU. Under `Balanced` and
`Powersave`, hardware selects the operating point within that CPU's policy
and thermal bounds. The pinned worker applies changes to those bounds or EPP
even when desired performance stays zero. CPUs that advertise EPP receive
the policy's preference. Intel HWP keeps an explicit desired (the capped
max) under `Performance`, and only the legacy `_PSS` backend keeps an
explicit graded target. The utilisation signal is
graded run-time accounting, Linux
`schedutil` style: `cpu_times` deltas (busy over busy + idle + iowait)
since the last sample, re-anchored at every scheduler Idle↔Active edge.
The sample is event-driven — the scheduler calls the governor's edge hook
on Idle↔Active transitions (rate-limited to 1 ms per CPU) and wakes the
owning CPU's governor worker — with the 100 ms deferrable tick as the
periodic backstop. A scheduler policy may also state the frequency
directly through the frequency-hint hook
(`narf_scheduler::set_freq_hint`, `CpuSchedContext::set_freq_hint`):
`FreqHint::Util` replaces the sampled utilisation under `Balanced` /
`Powersave`, `FreqHint::TargetKhz` converts through the CPU's nominal
anchor and clamps into the window, `FreqHint::Clear` withdraws it.
Hints are sticky until replaced or cleared, and the hook itself only
stores atomics and wakes the worker (rate-limited like the edge hook),
so it is safe from any policy hook. On `_PSS` the sampled utilisation, or a
`FreqHint::Util` in its place, is held between the utilisation clamps of the
CPU's tasks (`narf_scheduler::uclamp::perf_request`, Linux
`sugov_effective_cpu_perf`). The worker leaves itself out of them, a clamp that
changes wakes it at the CPU's next tick, and a maximum that the tasks have
reached is written even inside the hysteresis band (`sugov_hold_freq`). HWP and
amd-pstate choose by themselves and do not see the clamps, as in Linux's active
modes. On amd-pstate, which has no
governor worker, a per-CPU hint applier (spawned pinned by
`start_workers`) applies the stored hint as the policy's
minimum-frequency request — util interpolates the cpuinfo range, an
explicit target clamps into it — and the thermal ceiling still binds
through `aggregate_limits`.
The syscall bridge rejects remote-CPU policy/EPP writes until an IPI
rendezvous path can execute the operation on the named CPU.
On these backends `Performance` requests highest with a nominal floor and
EPP 0; `Powersave` caps max at nominal with EPP 255; `Userspace` leaves
desired performance autonomous while accepting explicit range/EPP control.
HWP and CPPC performance values are unitless 0..=255 hints, not frequencies.

Loadable cpufreq drivers (phase 1: KABI only, tracker #2932). The
core, the governor, telemetry, and the thermal cooling device stay
built-in (Linux: core + governor built-in, drivers modular). A driver
module registers through `narf_register_cpufreq_driver` (kind `0`
Intel HWP, `1` AMD CPPC, `2` ACPI `_PSS`) with its `init_cpu` /
`program` callbacks required and `current` / `suspend` / `resume` /
`exit_cpu` optional; the module declares
`required_caps=CpufreqDriver:Write`, and the registration is
single-driver (a second registration fails `-EBUSY`, as Linux's
`-EEXIST`). The driver is a pure executor — the core owns policy,
the tick, the thermal ceiling, sysfs, and the pinned per-CPU
workers, and hands the driver a finished request window per CPU
(Linux `amd-pstate` passive mode). The gp-safe MSR accessors
(`narf_rdmsr_safe` / `narf_wrmsr_safe`) and `narf_cpuid` /
`narf_cpu_current` are the only hardware primitives a driver needs.
Phase 1 proves the exports resolve and the cap gates; the core does
not call any driver callback yet. Phase 2 (core refactor) owns the
internal driver interface the built-in backends go through with no
behaviour change, the tick-through-the-gate entry path, the
registration re-resolve on late load (Linux cpu-drivers.rst §1.2),
and the kind-vs-hardware `-ENODEV` check. The `_PSS` backend is
still a stub (`read_pss_package` returns `None`, `write_desired_pss`
is a deferred no-op) and is not a module candidate until the backend
is real. The kinds are all x86's. On aarch64 the registration answers
`-ENODEV`: the drivers above are built in.

### 3.3 Suspend / resume

```rust
pub async fn suspend(target: SuspendTarget, cap: &Cap<Power, Suspend>) -> SuspendOutcome;

pub trait AsyncSystemPm: Send + Sync {
    fn domain(&self) -> DomainId { DomainId::FRAME } // where the driver's state is
    fn prepare_suspend(&self) -> SystemPmFuture<'_>;
    fn prepare_suspend_target(&self, target: SystemSleepState) -> SystemPmFuture<'_>;
    fn resume_from_suspend(&self) -> SystemPmFuture<'_>;
}
pub enum SystemSleepState { S0Idle, S3, S4, S5 }   // S5: wake routes kept through power-off
impl SystemSleepState { pub fn wowlan_allowed(self) -> bool; } // S0Idle/S3 only; freeze never arms WoWLAN
pub fn register_async_system_pm(name: &str, ops: TcbArc<dyn AsyncSystemPm>);
pub async fn prepare_async_system_pm_for(target: SystemSleepState) -> AsyncSystemPmTransition;
pub async fn suspend_async(cap: &Cap<Power, Invoke>) -> Result<(), SuspendError>;

pub enum SuspendTarget { Freeze, StandbyS1, SuspendToRamS3, SuspendToDiskS4 }
pub enum SuspendOutcome { WokeUp(Cause), Aborted(Reason) }
```

Flow of `suspend_async` and the s2idle equivalent (`suspend_frozen`):

1. Tell the kernel threads that must stop first (`SleepNotifiers`, Linux's PM
   notifiers): the hwrng feeder finishes its read and starts no other.
   Hibernation does the same before its filesystem sync, and
   `software_resume` before it reads the image (`PM_RESTORE_PREPARE`).
2. Freeze user tasks (`freeze_processes`), then the kernel's freezable work
   (`freeze_kernel_threads`), as `suspend_freeze_processes` does. One that does
   not freeze aborts the suspend: `SuspendError::Aborted`, with the failure at
   `SuspendStep::Freeze`. Hibernation freezes in the same order.
3. Prepare the `AsyncSystemPm` devices, and wait for the AML evaluations that
   other tasks began meanwhile (`freezer::wait_for_aml`). A USB bus goes down
   here, so writeback to a disk on it has to be finished.
4. Suspend every device (`device_pm`, reverse registration order).
5. Save the remaining CPU state, suspend the timekeeper and enter the
   low-power state (arch-specific). For S3 the wake sources' interrupts stay on
   until then, and a wakeup event that has come by then ends the suspend.
6. On wake: restore the arch state, interrupt remapping and the IOAPIC
   entries saved before the sleep (`ioapic_resume`), resume the timekeeper
   with the length of the sleep, restart the HPET and its tick broadcast
   (`timer_pump::resume`), then the devices, and undo steps 3, 2 and 1.

`suspend::set_display_engine_off(bool)` is the GPU driver's word, given in its
part of step 3 of a suspend-to-idle and taken back at its resume, that the
display engine is off in this sleep. An SoC driver reads it with
`suspend::display_engine_off()` to know whether to expect S0i3. The default is
"on".

The synchronous entries `suspend` and `suspend_to_idle` start at step 4. A
wakeup event during any of steps 2 to 4 (`pm_wakeup_pending()`) aborts the
suspend.

**Time.** CLOCK_MONOTONIC stands still during the sleep and CLOCK_BOOTTIME and
CLOCK_REALTIME do not. S3 and hibernation stop or reset the counter, so
`sleep_clock` takes the length of the sleep from the CMOS RTC, Linux's
persistent clock: `timekeeping_suspend` right before the sleep and
`timekeeping_resume` before any device resumes, with Linux's correction for the
RTC's whole seconds (`old_delta`: a distance between the two clocks that changes
by less than 2 s is kept).

**Alarm timers.** `alarmtimer` is the suspend half of Linux's
`kernel/time/alarmtimer.c`. An RTC driver calls `alarmtimer::rtc_add_device()`
once its RTC is registered. If that can wake the machine, this makes the
platform device `alarmtimer.0.auto` with a wakeup source of its own. Its suspend
callback programs the RTC for the first alarm timer
(`narf_time::alarmtimer::take_soonest`). An alarm less than 2 s away refuses the
suspend (`Busy`), as does an RTC that fails, and either is a wakeup event, so
that autosleep waits for the alarm. Its resume callback takes the RTC's alarm
back. An alarm beyond the RTC's reach wakes the machine early, and the next
suspend sets it again. The device has no hibernation callbacks.

Wake environments (x86_64 S3). The FACS has two waking-vector
slots and firmware enters them in different modes:

- `XFirmwareWakingVector` (+24): firmware creates a 64-bit
  execution environment, but only when it sets
  `64BIT_WAKE_SUPPORTED_F` and OSPM sets `64BIT_WAKE_F`. This is
  the preferred path — the kernel's long-mode `s3_wake_entry`
  restores EFER (before CR3), CR3, FS/GS/KERNEL_GS, RSP, GDT/IDT,
  CR0/CR4, XCR0 (via `xsetbv` — XCR0 resets to 0x1 across S3 while
  CR4.OSXSAVE is restored, issue #2709), then RFLAGS, and jumps to
  the Rust continuation. The continuation restores `IA32_PAT`, then
  the boot CPU's speculation-control MSRs that
  `save_resume_context` saved (`narf_arch::x86_64::pm_msr`, Linux
  `msr_restore_context`; `arch/specification/cpu-security.md`,
  "System sleep"), and only then runs the resume hook.
- `FirmwareWakingVector` (+12): firmware enters it in real mode,
  at a sub-1 MiB address. The kernel copies a real-mode stub to
  phys 0x8000 (the AP trampoline page, dead after bring-up) and
  patches its parameter block with the PML4 phys and
  `s3_wake_entry`'s virtual address; the stub walks real →
  protected → long mode and jumps to `s3_wake_entry`. The PML4
  must be below 4 GiB (the stub loads CR3 with a 32-bit `mov`);
  otherwise the 32-bit path refuses and the suspend aborts.

Real sleep stays gated behind `S3_VALIDATED` (or the test
back-door `REAL_SLEEP_ARMED`): the gate is lifted only by Daniel
after a real S3 cycle is validated on silicon, not by the
trampoline landing. `S3_VALIDATED` is a bare word of the kernel
command line, applied by the `sleep-state-gates` initcall
(`Stage::PostCore`), as is `S2IDLE_VALIDATED` for suspend-to-idle.
`suspend::s3_available()` is Linux's `suspend_ops->valid(PM_SUSPEND_MEM)`:
supported, and armed or under a `pm_test` level.

`device_pm` is the synchronous fan-out, Linux's `dev_pm_ops`:

```rust
pub trait DevicePmOps: Send + Sync {
    fn domain(&self) -> DomainId { DomainId::FRAME } // where the driver's state is
    fn suspend(&self) -> Result<(), DevicePmError>;
    fn resume(&self) -> Result<(), DevicePmError>;
    fn freeze(&self) -> Result<(), DevicePmError> { self.suspend() }    // PMSG_FREEZE
    fn thaw(&self) -> Result<(), DevicePmError> { self.resume() }       // PMSG_THAW
    fn poweroff(&self) -> Result<(), DevicePmError> { self.suspend() }  // PMSG_HIBERNATE
    fn restore(&self) -> Result<(), DevicePmError> { self.resume() }    // PMSG_RESTORE
    // dpm_suspend_late / dpm_suspend_noirq / dpm_resume_noirq / dpm_resume_early:
    fn suspend_late(&self) -> Result<(), DevicePmError> { Ok(()) }
    fn suspend_noirq(&self) -> Result<(), DevicePmError> { Ok(()) }
    fn resume_noirq(&self) -> Result<(), DevicePmError> { Ok(()) }
    fn resume_early(&self) -> Result<(), DevicePmError> { Ok(()) }
    // SET_LATE_/NOIRQ_SYSTEM_SLEEP_PM_OPS defaults:
    fn freeze_late / poweroff_late { self.suspend_late() }
    fn freeze_noirq / poweroff_noirq { self.suspend_noirq() }
    fn thaw_noirq / restore_noirq { self.resume_noirq() }
    fn thaw_early / restore_early { self.resume_early() }
    fn prepare(&self) -> Result<bool, DevicePmError> { Ok(false) }  // dpm_prepare; true asks direct-complete
    fn runtime_suspended(&self) -> bool { false }   // pm_runtime_suspended gate
    fn may_wakeup(&self) -> bool { false }          // device_may_wakeup gate
    fn complete(&self) {}                // dpm_complete, prepared devices only
}
pub struct HibernationFns { pub freeze: PmFn, pub thaw: PmFn, pub poweroff: PmFn, pub restore: PmFn }
pub fn register_device_pm(name: &str, suspend: PmFn, resume: PmFn);
pub fn register_device_pm_hibernation(name: &str, suspend: PmFn, resume: PmFn, h: HibernationFns);
pub fn register_device_pm_ops(name: &str, ops: TcbArc<dyn DevicePmOps>);
pub fn register_device_pm_in_domain(name: &str, domain: DomainId, suspend: PmFn, resume: PmFn);
pub fn register_device_pm_hibernation(name: &str, domain: DomainId, suspend: PmFn, resume: PmFn, h: HibernationFns);
pub fn register_device_pm_ops(name: &str, ops: Arc<dyn DevicePmOps>);
pub fn device_pm_add_device(name: &str, addr: BusAddr) -> bool;   // registration acts for addr
pub fn set_device_pm_parent(name: &str, parent: &str) -> bool;    // dev->parent by name
pub fn set_device_pm_async(name: &str, enable: bool) -> bool;     // async for a named-parent entry
pub fn device_async_suspend_enabled(addr: BusAddr) -> bool;       // power.async_suspend
pub fn device_set_async_suspend(addr: BusAddr, enable: bool);     // device_{en,dis}able_async_suspend
pub fn suspend_all_devices() -> FanoutReport;   // reverse registration order
pub fn resume_all_devices() -> FanoutReport;    // forward
pub fn freeze_all_devices() -> FanoutReport;    // reverse
pub fn thaw_all_devices() -> FanoutReport;      // forward
pub fn poweroff_all_devices() -> FanoutReport;  // reverse
pub fn restore_all_devices() -> FanoutReport;   // forward
pub fn set_hibernate_recovering(recovering: bool);
pub fn hibernate_is_recovering() -> bool;       // pm_hibernate_is_recovering
```

**Protection domains.** A transition runs in the task that asked for it, and
the state that a callback touches is the memory of the driver's own domain. So
`DevicePmOps`, `AsyncSystemPm` and the runtime-PM operations name that domain
(`domain()`, `FRAME` by default: no crossing). It is asked once, at the
registration. The core enters it for every callback, for every poll of an
asynchronous one, and to drop the object. The object itself is cloned and
dropped by the fan-out under its own rights, so it is shared memory
(`narf_lib::sync::shared_arc`), and a registration of one that is not stops in
a debug build (`narf_memory::debug_assert_shared`). Thermal policies, cooling
devices, supply extensions, wake notifiers, battery and AC subscribers and
devfreq profiles are checked the same way. Linux has no counterpart: its
kernel is one address space.

The hibernation callbacks default as `SET_SYSTEM_SLEEP_PM_OPS` sets them,
for trait implementations and plain registrations alike: freeze and
poweroff run the suspend, thaw and restore the resume. A
`register_device_pm_hibernation` set replaces them; amdgpu's thaw, for
one, resumes only while recovering.

Each fan-out starts with `dpm_prepare`: every device's `prepare`, parents
and suppliers first, stopping at the first failure (nothing suspends, the
devices after it are not prepared). A device whose `prepare` asks for
direct-complete is left runtime-suspended across a sleep transition —
never freeze or hibernation — when it is runtime-suspended and may not
wake the system (`power.direct_complete`): its suspend, late, noirq and
matching resume callbacks are skipped and only its `complete` runs, which
owns re-enabling runtime PM or requesting a runtime resume. A device that
does not direct-complete clears the flag on its superiors, so a bridge
never skips while a child suspends. `PciSystemPm` forwards the driver's
`prepare` (`pm_generic_prepare`) and answers the two gates from
`pm_runtime_suspended` / `device_may_wakeup`; no vendor driver opts in
yet. Not modelled: `DPM_FLAG_NEVER_SKIP` / `SMART_PREPARE` /
`SMART_SUSPEND`, `no_pm_callbacks`, and wakeup-path propagation beyond
the may-wakeup gate. Then Linux's three phases over every registered
device: suspend side `dpm_suspend` (normal callback, reverse registration
order), then `dpm_suspend_late`, then `dpm_suspend_noirq`; resume side
`dpm_resume_noirq`, `dpm_resume_early`, then `dpm_resume` (forward), then
`dpm_complete`: every prepared device's `complete`, in reverse order,
whatever its suspend did.
As in `drivers/base/power/main.c`, a failing normal callback stops its pass
at that device (`dpm_suspend`): the devices after it are not called, the
late and noirq passes are skipped, and the failing device is the report's
last outcome (`dpm_save_failed_dev`). A failing late or noirq callback stops
that pass and resumes the devices it already did (`dpm_resume_early` /
`dpm_resume_noirq`, as `PMSG_RECOVER` for a freeze). Each resume phase runs
only for devices whose matching suspend phase ran and succeeded
(`is_suspended` / `is_late_suspended` / `is_noirq_suspended`), so a device
whose suspend failed is never resumed: its driver undoes its own failed
suspend. A report has one outcome per device whose callbacks ran: the first
error of any of its phases. A pending wakeup (`pm_wakeup_pending()`) ends the
normal and the late pass before the next device, as in `device_suspend` and
`device_suspend_late`; the report says so in `wakeup_pending`, with no device at
fault. A callback that fails, on either side, is logged as `pm_dev_err` does,
at `KERN_ERR`: `<name>: PM: failed to resume async: error -5` (`late`, `early`,
`noirq` for the other phases, `async` for an async device; an asynchronous
system-PM hook's failed resume likewise). The errno is `DeviceSuspendError::errno`:
`DriverError` -5, `Busy` -16, `NotImplemented` -95. A resume goes on after it.

`device_pm::in_transition()` is `true` in a task that runs the transition: the
coordinator from its first suspend callback to its last resume one, and any
task while it runs a callback (`TransitionTask`). A block driver whose device
is suspended holds requests until the resume, and must fail those of such a
task instead: the resume waits for that task. A driver that can hold requests
this way is `nvme` (its spec, "System suspend / resume").

Asynchronous suspend (`dpm_async`, `pm_async_enabled()` at 1, the default):
a registration made while `narf_bus::driver_match::probe_all` probes a
device (`narf_bus::device_link::probing_device`), or named by
`device_pm_add_device`, acts for that bus device. The first registration of
a device is its own: its parent is the registration of the nearest PCI
bridge above it, and its device links' suppliers (`narf_bus::device_link`)
come before it too, as does the bus's registration of a PCI function (§3.5a). A later registration of the same device is the first's
child. `set_device_pm_parent` names a parent for any registration. Each
transition orders the registrations into a `dpm_list` (superiors first,
registration order otherwise; a cycle drops its open edges). A registration
is async when it is the first of each of its devices and every such
device's `power.async_suspend` is set. That flag starts set for PCI
functions (`pci_pm_init`) unless `quirk_jmicron_async_suspend` cleared it,
and is clear for other devices; the function's `power/async` changes it. A
registration with no device is async only through `set_device_pm_async` and
a named parent. In each suspend, late, noirq and matching resume phase,
async devices run once their subordinates (suspend: children, consumers,
`dpm_wait_for_subordinate`) or superiors (resume: parent, suppliers,
`dpm_wait_for_superior`) are done. They run on the calling CPU and on helper
tasks pinned to up to 8 other online CPUs. Sync devices run on the calling
CPU in list order. A registration of unknown place (no device, no named
parent) is a barrier: every async registration before it in the list is its
superior and every one after it its subordinate, so registration order
still holds between them. A failing suspend callback sets the phase's
`async_error`: devices not yet started skip their callback, the walk stops,
and the callbacks in flight are waited for. Resume phases record failures
and go on. Reports list outcomes in completion order. `complete` stays
in order. With `pm_async` at 0, or with no async registration, every phase
is the in-order walk above.

`system_pm::AsyncSystemPm` is the interrupt-live bracket around the
synchronous `device_pm::DevicePmOps` fan-out. Registration is parent → child;
`prepare_suspend` runs child → parent, and the matching resume runs parent →
child after the synchronous fan-out has restored PCI/platform delivery. The
registry snapshots its entries and releases its lock before every await. A
failed prepare must leave its own device usable; the coordinator resumes every
earlier successful hook before it returns `SuspendError::Aborted`.

The coordinator passes its actual target: s2idle uses `S0Idle`, suspend-to-RAM
uses `S3`, hibernation `S4`. For `S4`, preparation is Linux's `freeze`: the
device is quiesced and whatever must outlive power loss is moved into system
memory, which the image captures. `hibernate` (§3.6.0f) prepares for `S4`, and
the hooks stay prepared until it ends: while the image is written and the
machine powers off, only the synchronous callbacks run (`thaw_all_devices`,
`poweroff_all_devices`). The paired resume is `restore` in the resumed image, or
`thaw` after a failed snapshot or write; the device may have lost power either
way. `prepare_suspend_target` defaults to the
existing no-argument preparation so current drivers retain their behavior. The legacy
`prepare_async_system_pm()` entry remains the S3 wrapper. Firmware wake
owners use the target for `_DSW(enable,Sx,Dx)` instead of guessing it from
callback order. Platform composition schedules the asynchronous entry from
the executor; an interrupt-driven driver must never use a nested `block_on`.

The `wake-test` profile provides `unsafe system_pm::__test_registry_scope`:
its guard temporarily owns and restores only asynchronous PM registrations.
The caller serializes registration and drives all created transitions to
terminal completion before Drop. Scheduler initialization and queued tasks
are not reset by this fixture.
This profile forwards only the required bus/ACPI/AML wake fixtures; it does
not activate token/TPM fixture providers. The existing `kernel-test` profile
retains those independent providers and includes the wake tests as well.

#### LPS0 notifications around suspend-to-idle

`lps0` is Linux's `drivers/acpi/x86/s2idle.c` LPS0 half:

```rust
pub trait Dsm {
    fn path(&self) -> &str;
    fn call(&mut self, uuid: [u8; 16], revision: u64, function: u32) -> Option<narf_aml::Value>;
}
pub struct Lps0 { pub amd: bool, pub vendor: Option<u32>, pub microsoft: Option<u32> }
impl Lps0 {
    pub fn attach(dsm: &mut impl Dsm, amd: bool, hid: Option<&str>) -> Option<Self>;
    pub fn prepare_late(&self, dsm: &mut impl Dsm);
    pub fn restore_early(&self, dsm: &mut impl Dsm);
}
pub trait Handler: Sync { fn name(&self) -> &'static str; fn prepare(&self) {} fn check(&self) {} fn restore(&self) {} }
pub fn setup() -> bool;              // lps0_device_attach, x86_64 Subsys initcall
pub fn attached() -> bool;
pub fn register(handler: &'static dyn Handler);   // acpi_register_lps0_dev
pub fn has_handler(name: &str) -> bool;
pub fn begin();                      // acpi_s2idle_begin_lps0
pub fn prepare_late(); pub fn check(); pub fn restore_early();
```

`setup` attaches the first device whose `_HID` or `_CID` is `PNP0D80`. The
masks are each UUID's function-0 buffer of one to four bytes:
- the Microsoft UUID;
- AMD's UUID on AMD CPUs, otherwise Intel's.

`None` is a failed evaluation. With both failed, nothing attaches. On AMD
the Picasso HIDs (`AMD0004`, `AMD0005`, `AMDI0005`) shift a vendor mask
above 0x3 left by one and set bit 0. Calls after function 0 use revision 0
on AMD and 1 on Intel, and a function runs only if its mask lists it.

Suspend-to-idle calls `prepare_late` after the device fan-out and the
framebuffer blank, before the other CPUs stop:
- screen off;
- LPS0 entry (on AMD the vendor entry comes before the Microsoft Modern
  Standby pair, on Intel after it);
- each handler's `prepare`.

`check` runs each handler's `check` before every park iteration.
`restore_early` runs before any device resumes:
- each handler's `restore`;
- LPS0 exit;
- the Microsoft exit, display-on intent and Modern Standby exit;
- screen on.

Without an attached device all three do nothing, nor with
`acpi.sleep_no_lps0=1`. The handler registered last runs first.

With `acpi.check_lps0_constraints=1` the first `begin` reads the vendor's list of
device constraints (function 1), in AMD's shape or in Intel's. `prepare_late`
compares it with the devices before the screen-off call. A device in a lighter
power state than its minimum keeps the machine from its deepest state and is
named in the log: `LPI: Constraint not met; min power state:D3hot current power
state:D0`. One whose power the firmware does not control is named once. With
`pm_debug_messages` each `_DSM` transition is logged.

### 3.3a Typed PCI firmware policy metadata

`pci_firmware::PciMetadata::discover(&Cap<BusDeviceCap, Write>, BusDevice)`
walks actual registered PCI bridges inside the current endpoint invocation,
then resolves exact `_SEG`/`_BBN` roots and immediate `_ADR` children inside
the installed platform Power owner's invocation. Matching itself also enters
a fresh endpoint invocation, so the prior topology receipt alone never grants
later firmware execution. It requires no PM capability,
`_PRW` or SCI. The trusted binding must pair that capability and function,
as in the existing bus interface. Namespace replacement must not race live
facades. `endpoint_path()` returns cached identity only, not a current grant.
A missing exact endpoint produces `None`; an ancestor never supplies its
policy tables. Root/topology ambiguity, firmware evaluation failure and
unavailable/revoked authority remain distinct diagnostics.

`object(PciMetadataKey::{Wrds,Ewrd,Wgds,Ppag,Wtas,Wrdd,Splc,Eckv,Wbem,Dsbr,
Glai,Wpfc})` returns the actual optional `narf_aml::Value` from the selected
known endpoint object (Linux `iwlwifi/fw/acpi.h` method names).
`dsm(PciDsm::IntelWifi, function)` executes the exact endpoint's `_DSM` with
the fixed Intel Wi-Fi GUID F21202BF-8F78-4DC6-A5B3-1F738E285ADE, revision 0
and an empty argument package, as `acpi_evaluate_dsm(.., NULL)` does; an
absent endpoint or `_DSM` is `Ok(None)`, a failing or void `_DSM` a firmware
error. Callers choose only the function index, never a GUID or arguments. Every query runs
inside both current endpoint and retained platform invocations, including
queries whose cached endpoint is absent. Existing firmware errors cannot
become absent optional data. Firmware methods may have supported side effects;
this is firmware execution rather than a read-only evaluator. The facade
exposes neither its platform capability nor an arbitrary evaluator callback.
Metadata supplies no radio or transmit grant: drivers apply the relevant
Linux optional-data/error behavior and require their own current native
firmware/RF ownership and command receipts. An absent table does not invent a
new radio admission prerequisite or erase a previously programmed limit.

The `wake-test` feature adds `unsafe __test_platform_authority_scope`, which
invokes a provided fixture grant, restores the prior installed grant on Drop,
and mints no production authority. Callers serialize all metadata/wake users,
retire their work before scope exit, and separately own namespace/ECAM scopes.

### 3.3b Firmware-owned PCI wake routes

`pci_wake::install_authority(&Cap<Power, Grant>)` retains the platform
composition root's already-issued grant. `PciWake::discover(endpoint_cap,
device)` requires the driver's existing `Cap<BusDeviceCap, Write>` and that
installed grant. It reads actual PCI topology under current endpoint
invocation, matches one exact AML `PNP0A03`/`PNP0A08` root by `_SEG`/`_BBN`,
and follows immediate `_ADR` children for the actual devfn hops. The nearest
exact endpoint/ancestor `_PRW`, including the actual host-bridge fallback,
must contain exactly two integers: fixed-FADT GPE number and deepest S-state.
Ambiguous roots/functions, external GPE-device references and power-resource
packages are refused. No suffix-matched name or board-profile GPE can supply
a route. An installed SCI and validated byte-port FADT GPE are required.
Discovery evaluates firmware objects inside the granted Power operation and
rechecks endpoint authority at matching entry, deferring explicit PME/GPE
arming. Firmware methods used by `_ADR`, `_PRW` or
other metadata objects may themselves have supported side effects; discovery
does not promise a read-only firmware interpreter.
Route objects and firmware wake methods use `narf_aml::eval::strict`, whose
bounded profile propagates helper/OpRegion errors and refuses unsupported
instructions. The compatibility evaluator's best-effort result is never a
wake receipt.

As with the existing bus config-space interface, the trusted driver binding
must supply an endpoint capability and `BusDevice` for the same exclusively
owned function. The current `BusDeviceCap` has no recorded PCI-address binding;
its invocation validates the capability epoch without proving that pairing.
Exact AML topology resolution does not replace this caller precondition.
The endpoint's grant cannot authorize another PCI function or a Root Port.

`PciWake::arm(SleepState, pci::pme::WakeState)` checks both current grants,
the actual PME-support bit and `_PRW` sleep bound. It retains the GPE lease,
calls `_DSW(1,Sx,Dx)` or `_PSW(1)` only when `_DSW` is absent, and enables the
endpoint PME source with native readback. When the shared ACPI device PM
(`acpi_device_pm`) already scanned the route's `_PRW` device and it can wake
(the ACPI platform of another function under the same root port), the owner
joins that device's reference-counted preparation instead
(`acpi_enable_wakeup_device_power` / `acpi_disable_wakeup_device_power`:
`_DSW(1, Sx, 3)` and the wake power resources once, `_DSW(0, 0, 0)` only at
the last undo), so neither user disables the other's wake. GPE leases stay
exclusive between `PciWake` owners (a second claim is `Busy`); ACPI device
PM's `acpi_enable_gpe` references coexist with a lease. Both firmware methods may be absent;
an existing failing method is a failure. The GPE lease preserves pre-existing
and subsequently requested runtime enables. D3cold is refused because the
power-resource/auxiliary-supply owner is absent. The route owner does not
change D-state or write a bridge through an endpoint capability. This API is the
route that the firmware owns. Where `_OSC` gave PME to the system, the interrupt
of the root port wakes it too while a route is armed (`narf_bus::pcie_pme`), and
the PME status of the function is left to the owner of the route.

`admits(SleepState, WakeState)` also checks the exact endpoint's optional
`_S0W` or `_S3D`/`_S3W` bounds before choosing its D-state. An ancestor's
`_PRW` never supplies child power-policy objects. With `_S3D` but no `_S3W`,
the wake ceiling stays at `_S3D`; without either, the caller's actual PCI
capability bounds the default ceiling. Malformed or contradictory bounds
are refused. Endpoint `_PSx`/`_PRx` sequences require an ACPI device-power
owner and are explicitly unsupported by this bounded route owner; discovery
checks their namespace presence without executing a power method. `arm`
repeats this admission before arming. Callers serialize power-state/config
access and honor every actual D3hot transition delay.

GPE ownership is established before firmware routing and endpoint PME enable:
this reserves the shared bit before side effects, preserves an existing
runtime event, and captures early SCI delivery. Only disabled stale status
is cleared, before the endpoint source is enabled. This order prevents a
later GPE setup from erasing a newly armed device wake event; it does not
infer Root Port ownership from Linux's native-PME ordering.

`disarm()` reads and disables the exact endpoint source, disables firmware
wake and releases its exact GPE lease. `WakeEvidence` reports only observed
PME_Status/GPE delivery, which cannot identify a packet or prove a firmware
trigger. Every stage and granted capability stays retained on failure;
dropping an owner attempts synchronous cleanup and quarantines its remaining
ownership if cleanup fails. Callers must complete cleanup before a new
normal device generation. `quarantined_count()` exposes the retained failures.
`quarantine(self)` consumes an actual owner without hardware I/O when a
caller's synchronous Drop cannot settle an outstanding device-power
transition. It retains the same endpoint/GPE/capability ownership and returns
no cleanup receipt; it cannot grant a new owner or release the route.
`keep_armed_through_poweroff(self) -> Result<(), Self>` retains an armed owner
(typically `arm(SleepState::S5, ..)`, whose `_DSW` sees sleep state 5 and
which `_PRW` must reach S5 to admit) without cleanup for `power_off`: its PME
enable, `_DSW` and GPE lease survive, and the lease stays in the wake mask
`acpi_hw_legacy_sleep` enables alone before SLP_EN. An unarmed owner is handed
back; `poweroff_armed_count()` reports the kept owners.
Observed evidence remains attached to the owner through rollback and repeated
cleanup; only a new arm starts a new observation cycle.
PME observations are retained independently of the terminal disable result.
GPE observation reset/consumption occurs within the ACPI lease's exclusive
claim/release handoff, so failed second claims and old host cleanup cannot
erase another generation's observed wake.

The SCI hard-IRQ path calls `note_gpe_irq` before deferring AML. It performs
atomic recording and ends a suspend in progress only for a currently leased
GPE. Recorded leased-GPE evidence stays until terminal cleanup; SCI has already W1C-cleared its physical status and
must not be assumed to retrigger it. This adds no aarch64 wake route: fixed
FADT byte-port GPE/SCI ownership is currently x86_64-only, and the existing
aarch64 production s2idle gate remains closed. A route alone does not
implement a wireless driver's associated suspend, offloads or secure resume.

`suspend::suspend_async(&Cap<Power, Invoke>)` is the required entry point for
drivers whose suspend protocol waits on firmware interrupts. `suspend` remains
the no-await compatibility path for ordinary `DevicePmOps` implementations.
Both paths abort with `SuspendError::Aborted` when a device callback fails,
including `Busy` from outstanding work, run the applicable resume callbacks to
undo partial quiescing, and return the phase to `Idle` without blanking the
framebuffer or entering platform sleep. `arm_s3_resume` uses the synchronous
compatibility path and does not suspend devices twice.

Suspend-to-idle (the `Freeze` target above) is implemented in `s2idle`:

```rust
pub fn suspend_to_idle(cap: &Cap<Power, Invoke>) -> Result<(), SuspendError>;
pub async fn suspend_to_idle_async(cap: &Cap<Power, Invoke>) -> Result<(), SuspendError>;
pub fn s2idle_supported() -> bool;   // the platform could park
pub fn s2idle_available() -> bool;   // the state can be entered now
pub struct S2idleOps { pub prepare: fn(), pub wake: fn() -> bool, pub restore: fn() }
pub fn s2idle_set_ops(ops: S2idleOps);
pub fn enable_production_s2idle(cap: &Cap<Power, Invoke>) -> Result<bool, SuspendError>;
```

s2idle shares the S3 transition claim, phase observable, `device_pm` /
`system_pm` fan-outs, framebuffer hooks, and production-gating posture (test
arm, cap-gated opt-in, `S2IDLE_VALIDATED` boot token). It differs where the
semantics differ: no `\_S3_` / FADT requirement (`s2idle_supported()` needs
an arch park primitive plus a wake source deliverable under the park mask),
no CPU context save or resume trampoline (the
CPU never loses power — execution stays in the caller's frame), no TSC
snapshot, no `\_PTS` / FACS / PM1 write.

The order is `suspend_enter`'s: the devices' suspend and late suspend, the
platform's `prepare`, the devices' noirq suspend, the LPS0 entry, the
`pm_test` level `platform`, the loop, and all of it back in reverse
(`device_pm::set_platform_noirq` puts `prepare` and `restore` between the late
and the noirq phase). `pm_test` `devices` ends after the devices' suspend, for
S3 too: their late and noirq suspend do not run, and the platform is left alone.

Every CPU stays online in the loop and waits in its deepest idle state, without
which the package does not reach its own (`s2idle_cpus.rs`). The tasks of the
other CPUs do not run: `nonboot_cpu::disable_nonboot_cpus(false)` parks their
executors between polls (scheduler §3.5.1), and `cpu_lifecycle::set_parked_idle`
gives a parked CPU its wait. `s2idle_enter` sets the state, interrupts them all
(`wake_up_all_idle_cpus`), and each then does what `cpuidle_enter_s2idle` does:
`tick_freeze` stops its timer, and the last CPU stops the clocks
(`timekeeping_suspend`); the CPU waits in the idle state with the longest exit
latency that user space has not turned off, other than C1, by MWAIT or by the I/O
port of its `_CST`, with interrupts off (`executor::prepare_s2idle`,
`enter_s2idle`); `tick_unfreeze` starts the clocks again on the first CPU that is
back. A wakeup ends the wait of the suspending CPU, which then interrupts the
others, and between two waits they halt with their timers running. `stateK/s2idle`
in sysfs counts those waits.

A CPU with no such state stops neither its timer nor the clocks, as in
`cpuidle_idle_call`: it takes its deepest idle state without them
(`executor::prepare_deepest`), often a halt, with only its tick stopped. The
clocks then run in the whole sleep, since only the last CPU stops them, and
`stateK/usage` counts the wait. `scheduler::touch_stall_watchdog` tells the stall
watchdog after each wait that no CPU was to serve its tasks up to then. Perf
events stay on the counters of their CPUs.

`cpu_wakeup_latency_qos_limit` (`narf_power_core::qos`) bounds the exit latency of
the state that a CPU may take in the sleep. A program sets it with
`/dev/cpu_wakeup_latency`, as it sets the limit for a running system with
`/dev/cpu_dma_latency` (`cpu_latency_dev.rs`, `kernel/power/qos.c`): an open file
is a request, a write gives it microseconds, a read the smallest of all requests.
The governor obeys both (`cpuidle_governor_latency_req`), and a new limit for the
running system wakes the idle CPUs (`scheduler::wake_up_all_idle_cpus`).

`iosf_mbi::PmicBus::block` keeps the P-Unit of a Bay Trail or Cherry Trail off the
I2C bus to the power chip until its result is dropped
(`iosf_mbi_block_punit_i2c_access`). The first user asks for the semaphore, for up
to 500 ms, and the last one gives it back. Meanwhile a request of 0 us keeps the
CPUs out of deep idle states, as entering one would need the P-Unit to use the bus.
`pmic_bus()` is the bus of this machine, if it has the mailbox
(`narf_bus::iosf_mbi`).

`lpss_iosf` lets the two DMA controllers of the LPSS in a Bay Trail or Cherry Trail
sleep, which the firmware cannot (`lpss_iosf_enter_d3_state` and `_exit_d3_state` of
`drivers/acpi/x86/lpss.c`). A driver calls `enter_d3_state()` after its LPSS device
went to sleep. The DMA controllers follow if the PMC (`pmc_atom_read`) says that no
other device of the LPSS or the storage controllers runs. `exit_d3_state()`, before
a device wakes, wakes them first. The I2C and SPI drivers do this, at run time and
in a suspend-to-idle.

`acpi_lpss::PowerDomain` is `acpi_lpss_pm_domain` for one device: it keeps the private
registers, runs the ACPI methods and calls `lpss_iosf`. It takes the ports from Skylake
on too (`drivers/mfd/intel-lpss.c`). `PlatformPm` calls a driver (`PlatformDriver`)
around it, at run time and in a sleep, always with the power on: the driver's suspend
is in the suspend phase and the power goes in the late one.

`serial_pm` gives the serial drivers their sleep, since they lie below this crate. A PCI
port is shut down and programmed again (`pciserial_suspend_one`). `probe_lpss` finds the
ports of an LPSS (`8250_dw.c`), maps them and registers them. Such a port has neither
clock nor power while nobody has it open (`dw8250_runtime_suspend`):
`registry::opened` and `closed` of the serial crate are its users.

`sdhci_acpi` finds the SD hosts of Intel chips in the ACPI tables and says what is behind
each: an eMMC, an SD slot or an SDIO card (`sdhci_acpi_uids`). `Host::power_on` gives the
host and its card power for the probe, and `Host::attach` puts the host and its driver into
the `PlatformPm` above. A host without a driver sleeps (`Host::leave_off`), as the DMA
controllers of the LPSS wait for every one of them. The driver never runs before the bridge
of a Bay Trail was set again (`sdhci_acpi_byt_setting`).

`pmc_atom` is that PMC (`drivers/platform/x86/pmc_atom.c`). At boot it keeps the LPC
clock and the GPIOs from ending S0ix and registers the clocks that the chip gives to
the board (`clk-pmc-atom.c`): `pmc_plt_clk_0` to `_5`, of which 3 is also `mclk` and
4 `ether_clk`. What the firmware left on and no driver took stops at the end of the
boot, unless the command line has `clk_ignore_unused` or the machine is one of
`critclk_systems`. In `/sys/kernel/debug/pmc_atom/`, `dev_state` has the devices that
sleep, `pss_state` the power islands that are off and `sleep_state` the time in each
S0ix state. Before the CPUs wait in a suspend-to-idle, the log gets each device and
clock that keeps the chip from S0i3. `system::power_off` uses `pmc_power_off` if the
machine is still on after ACPI S5, or if the firmware has no S5.

`can_reach_deepest_state()` says whether the hardware can reach its deepest state
in this sleep: every CPU has such an idle state within the latency limit, and the graphics driver has said
in its suspend that the display engine is off (`suspend::set_display_engine_off`). Each
sleep begins with the display engine on.

From the devices' noirq suspend to their noirq resume no device interrupt runs a
handler (`narf_interrupts::wake::suspend_device_irqs`), and what arrives is
delivered at `resume_device_irqs`, before any device's `resume_early`: the
drivers wait for their interrupts in their resume, and a device that raises none
before its last is served, such as the i8042, would stay silent otherwise. A line
armed with `narf_interrupts::wake::enable_irq_wake`, the SCI among them, ends the
sleep (`pm_system_wakeup`). The CPUs wait with their timers off
(`timer_pump::tick_suspend_local`), as the clock stands still. A wakeup event at
another CPU interrupts the one that runs the suspend (`s2idle_wake`).

S3 suspends the device interrupts at the same place and resumes them there on
every way out, after a sleep and after an attempt that stopped before it. The SCI
stays on (`set_no_suspend`; its vector is the one its handler was installed on,
recorded in `narf_acpi`, not a FADT-derived value), since an event before the
sleep must still end the suspend. The wake hook brings back only what
`syscore_resume` does in Linux: the LAPIC, interrupt remapping, the IOAPICs and
the clocks. The firmware leaves the sleep state, the other CPUs start, and then
the devices resume, with their interrupts, in the thread that suspended them.

`s2idle_loop` asks the platform's `wake` before each halt, with interrupts
enabled and the clocks running; only the wait itself stands outside
CLOCK_MONOTONIC. No task runs there, so `wake` does in place what the interrupt
was about, and answers whether to wake up. The ACPI operations are the EC
driver's (`drivers/` §3, `ec_s2idle.rs`). What they need of deferred work goes
through `acpi_work`: `acpi_os_execute` queues work for a task of its own,
except while the suspend path holds the work and runs it itself (`hold`,
`run_queued`, `release`). An interrupt handler cannot allocate, so one with ACPI
work of its own (the GPIO events of `_AEI`) marks it pending for its task and
registers how to run it (`register_source`). The battery's check after a notification is such
work, so a battery at its critical level or at its alarm ends the sleep. A
suspend whose loop would start while a task that was stopped is inside an AML
method aborts: the loop could not get that task's mutexes.

A hard wakeup event (`narf_bus::wakeup::pm_wakeup_hard_event`, or
`acpi_pm_wakeup_event` while ACPI events are handled for suspend-to-idle) at any
time since the suspend began ends it, so an RTC alarm that goes off while the
devices suspend is not slept through.

A sleep state is offered only while it can be entered: `s2idle_available()` /
`s3_available()`, that is supported and armed. LINUX-GAP: Linux always offers
`freeze` and `mem` in `/sys/power/state` and `s2idle` in `mem_sleep`
(`pm_states_init`); only the S3 variant depends on the platform
(`valid_state`). NARF hides both until a suspend can complete, since a desktop
that finds one starts an automatic suspend with it. Until then
`/sys/power/state` and `mem_sleep` do not list the state, a write of it to
either file or to `autosleep` is `EINVAL`, `request_sleep` answers
`Unsupported` (autosleep and the wake locks go through it), the power service's
executor completes a lid, button or queued request with `NotImplemented`, both
suspend entries of the state return `NotImplemented` before they claim the
transition, and hibernation's `suspend` mode powers down instead. No task is
frozen and no device is called. `suspend_stats` counts a failure, `-EINVAL`,
only when a suspend entry was called; a refused write, lid or button calls
none. A `pm_test` level other than `none` offers every supported state for as
long as it is set, armed or not: such a run ends at its test point and never
sleeps. Suspend-to-idle has no step for `processors` and `core`. As in Linux's
`enter_state` it is refused there, by its entries (`UnsupportedTest`) and by
`request_sleep`, with a warning and `-EAGAIN`, which `suspend_stats` records.

Platform scope: the s2idle park is x86_64-only today. No aarch64 wake source
exists yet, so nothing could end the park there. `s2idle_supported()` therefore
returns `false` on aarch64 until a wake line is armed there (#868); the
`/sys/power/state` surface below inherits the gate, so `freeze` is neither
listed nor accepted there. The park machinery itself is arch-neutral and
stays exercised on aarch64 through the bounded test entry only.

Userspace requests a sleep state through `/sys/power/state`
(`sysfs_bridge::populate_power_state`), the kernel's only userspace suspend
trigger:

```rust
pub enum SleepState { Freeze, Mem, Disk }      // sleep_request
pub fn request_sleep(state: SleepState) -> Result<(), SleepRequestError>;
pub fn set_sleep_request_hook(hook: SleepRequestHook);
```

`show` lists exactly the states that can be entered (`freeze` iff
`s2idle_available()`, `mem` iff the `mem_sleep` choice is available, `disk` iff
hibernation is) and is empty with none; `store` is `EBUSY` while autosleep is
on, compares the whole line as `decode_state` does and returns `EINVAL` for an
unknown or unsupported state, `EPERM` for `disk` without hibernation, `EAGAIN`
for suspend-to-idle under `pm_test` `processors` or `core`, `ENODEV` when no
request consumer is installed, and `EPERM` when the consumer refuses. The
attr is root-owned 0644 like every writable sysfs attr — that mode/ownership
pair is the write-access decision, the analogue of the reboot handler's
CAP_SYS_BOOT gate. The store only *queues* the request with the policy path
(the composition-installed hook forwards to the power service, whose executor
owns the `Cap<Power, Invoke>` and executes the transition from task context);
the write therefore returns once the request is queued rather than blocking
until resume as Linux's does — a deliberate divergence required by the
capability model, since the writer holds no Power cap.

As built: the hook is installed by the platform power-service
composition (`drivers/platform`, Stage::Late, alongside the action
executor). With no composition installed the store keeps
its fail-closed shape: a supported state's write is refused
`ENODEV`, never silently dropped.

The rest of `/sys/power` (`sysfs_power::populate`, hooked from
`populate_power_state`) follows `kernel/power/{main,hibernate}.c` byte for
byte: `mem_sleep` (`s2idle [deep]`, only the offered variants; `mem` in
`state` and in `request_sleep` resolves to the choice, `mem_sleep::resolve`;
default `mem_sleep_default=`, else `deep` with S3 unless FADT LOW_POWER_S0
and an attached LPS0 device; `EBUSY` while autosleep is on), `autosleep` (the
current state alone, `off`; a written `mem` becomes the `mem_sleep` choice;
`disk` is always taken), `disk` (`platform` with `\_S4`, `shutdown`,
`reboot`, `suspend`, `test_resume`; `[disabled]` / `EPERM` without
hibernation; `system::current_hibernation_mode` drives the S4 power-down:
`suspend` restarts the secondary CPUs after the write and runs the
`mem_sleep` suspend core inside the hibernation's claim, with the async
prepare bracket resumed from S4 and prepared again for that state (and for S4
again if the suspend fails); a wake drops the
image and a failure powers down as `platform`/`shutdown`, which stays the
mode; `test_resume` reads the written image back through the resume path
(`resume_from` with the CPUs already stopped) and restores it without a
power-off), `resume` /
`resume_offset` (from `narf.resume=` / `narf.resume_offset=`; writes are
recorded, no post-boot restore runs), `wakeup_count`
(`narf_bus::wakeup_count`: a read waits while an event is in progress,
`EINTR` on a signal; a stale count or an event in progress is `EINVAL`; an
armed check aborts the next suspend before the device fan-out with
`-EBUSY`, step `suspend`), `pm_freeze_timeout`
(`freezer::freeze_timeout_msecs`), `pm_wakeup_irq` (`ENODATA` without a
wake IRQ) and `suspend_stats/` (`suspend_stats`: success/fail per suspend
entry, failed device/step from the prepare bracket and every device-PM
phase, hw sleep from AMD PMC's S0i3 residency, visible with FADT
LOW_POWER_S0; the same record is `suspend_stats_show`'s
`/sys/kernel/debug/suspend_stats`), `image_size` / `reserved_size` (`%lu`; defaults two fifths
of `MemTotal` and 1 MiB; `hibernate::snapshot::preallocate` shrinks every
registered shrinker until the image fits `max_size` — half of the memory
less `PAGES_FOR_IO` and twice the reserve — and on towards `image_size`, not
below `minimum_image_size`; the reserve also widens the copy margin),
`sync_on_suspend` (`pm_sync::pm_sleep_fs_sync`: one `sync_all` task, the
`pm_fs_sync_work`, waited for with a pending-wakeup check every 5 jiffies,
`-EBUSY` → `Aborted`; run by `suspend_async` / `suspend_to_idle_async` when
set and by `hibernate` always), `pm_async` (`pm_async=off`; gates the
asynchronous `device_pm` phases above) and the `CONFIG_PM_DEBUG` knobs
`pm_test` / `pm_print_times` / `pm_debug_messages` (`pm_debug`: `pm_test`
offers `none freezer devices platform core`, and takes `processors` with more
than one CPU online — the abort points of the S3 core; the s2idle core has
those up to `platform` — waits 5 s at the level, unwinds and reports
success; `pm_print_times` times device-PM callbacks, `pm_debug_messages`
gates the PM core's extra console lines), and `pm_trace` / `pm_trace_dev_match`
(`pm_trace`).

`pm_trace` (off by default; `drivers/base/power/trace.c`) leaves a trace of a
suspend in the CMOS RTC's date and time, which a hard reset keeps. While it is
on, each device callback of a suspend or resume writes a user part (0 before it,
its error after it, modulo 16), a hash of the step (modulo 997) and a hash of
the device's registered name (modulo 1009), in Linux's encoding; the devices
then suspend one after the other. Suspend-to-idle adds steps of its own between
the devices' suspend and resume, which Linux does not have: the platform's
prepare and restore, the LPS0 entry and exit, the other CPUs, each wakeup check
and each halt. The next boot prints `Magic number: user:step:device`, a
`hash matches file:line` with the step's name for the line in `pm_trace.rs`, and
the devices with the hash, which `pm_trace_dev_match` lists too. It has to start
within three minutes of the hang. From the first trace to the end of the suspend
the RTC is no clock: reading it is `EIO`, so no alarm can be set, and the
persistent clock is absent. The driver of the CMOS RTC provides the clock
(`pm_trace::init`); without one nothing is traced.

```rust
pub fn mem_sleep::current() -> MemSleep;  pub fn mem_sleep::set(MemSleep) -> Result<(), ()>;
pub fn suspend_stats::pm_report_hw_sleep_time(us: u64);  pub fn suspend_stats::pm_report_max_hw_sleep(us: u64);
pub async fn pm_sync::pm_sleep_fs_sync() -> Result<(), ()>;  pub fn pm_sync::{sync_on_suspend_enabled, pm_async_enabled};
pub fn pm_debug::{test_level, set_test_level, suspend_test, print_times, debug_messages};
pub fn pm_trace::{enabled, rtc_valid}() -> bool;  pub fn pm_trace::init(time: &MagicTime, write: fn(&MagicTime));
pub fn hibernate::snapshot::{image_size, reserved_size, set_image_size, set_reserved_size, image_target};
pub fn narf_bus::wakeup_count::{pm_get_wakeup_count, pm_save_wakeup_count, pm_wakeup_pending};
pub fn narf_bus::wakeup_count::{arm_wait, disarm_wait}(id: u64 /* , &Waker */);
pub fn narf_bus::wakeup_count::{pm_system_wakeup, pm_wakeup_clear}();  pub fn narf_bus::wakeup_count::set_s2idle_wake(wake: fn());
```

#### Suspend image and key custody (suspend service, S4)

The S4 image machinery of the power-suspend security design
(§5's "S4 via `hibernate` image" made concrete) lives in
`suspend_service`. The service is the only component that holds
unwrapped key material, under the `VkBytes` custody discipline of
`block/` (design §1.4): secrets live in `Secret32` — minted only
in `DomainId::KEYS` (or `FRAME`, the same forward-compatible gate
`VkBytes` documents), yielded only to a closure, zeroized on drop,
never `Clone`.

```rust
// suspend_service: custody anchors (design §3.2). Real anchors are
// separate lanes — FIDO token, TPM sealing, Argon2id passphrase;
// this surface is all the service ever knows about them.
pub trait KeyCustodyAnchor: Send + Sync {
    fn kind(&self) -> AnchorKind;   // Token | Tpm | Tee | Dice | Passphrase | Test
    fn wrap(&self, ctx: &WrapCtx, secret: &Secret32)
        -> Result<WrappedSlot, AnchorError>;
    fn unwrap(&self, ctx: &UnwrapCtx, slot: &WrappedSlot)
        -> Result<Secret32, AnchorError>;
    fn epoch(&self) -> Option<u64>;                       // default None
    fn advance_epoch(&self) -> Result<Option<u64>, AnchorError>;
}

pub struct SuspendService<E: KeyEntropy> { /* … */ }
impl SuspendService<HwKeyEntropy> { pub fn production() -> Self; }
impl<E: KeyEntropy> SuspendService<E> {
    pub fn create_epoch(&mut self) -> Result<u64, ServiceError>;
    /// Numbered by an anchor's counter; EpochInUse at or below a retained one.
    pub fn create_epoch_at(&mut self, epoch: u64) -> Result<u64, ServiceError>;
    pub fn enroll(&mut self, anchor: &dyn KeyCustodyAnchor)
        -> Result<SlotRecord, ServiceError>;
    pub fn revoke_slot(&mut self, epoch: u64, kind: AnchorKind,
                       params: &[u8]) -> Result<(), ServiceError>;
    pub fn rotate_epoch(&mut self, anchors: &[&dyn KeyCustodyAnchor])
        -> Result<u64, ServiceError>;
    pub fn retire_epoch(&mut self, epoch: u64) -> Result<(), ServiceError>;
    pub fn seal_image(&mut self, store: &mut dyn ImageStore,
                      policy: RecordedPolicy, image: &[u8])
        -> Result<[u8; 16], ServiceError>;
    pub fn open_with_anchor(&self, store: &dyn ImageStore,
                            anchor: &dyn KeyCustodyAnchor)
        -> Result<OpenedImage, ServiceError>;
    pub fn open_off(&self, store: &dyn ImageStore)
        -> Result<OpenedImage, ServiceError>;
    pub fn slot_area(&self) -> SlotArea;
}

// Reader trust order (design §6.2): no type before TrustedImage
// can yield plaintext.
pub fn parse_claims(store: &dyn ImageStore) -> Result<ImageClaims, ServiceError>;
pub fn open_with_sms(store: &dyn ImageStore, claims: ImageClaims,
                     sms: &Secret32) -> Result<OpenedImage, ServiceError>;
impl OpenedImage {
    pub fn verify_all(self, store: &dyn ImageStore)
        -> Result<TrustedImage, ServiceError>;
}
impl TrustedImage {
    pub fn read_chunk(&self, store: &dyn ImageStore, index: u64,
                      out: &mut Vec<u8>) -> Result<(), ServiceError>;
}

pub struct RecordedPolicy { pub level: PolicyLevel, pub policy_epoch: u64 }
pub enum PolicyLevel { Off, Passphrase, Token, TokenTpm, Tpm }
```

```rust
// suspend_service::hooks: the state-hook contract (design §5).
// Hooks hand plaintext in and get plaintext back, inside the call;
// no key material ever crosses this API — the service derives
// per-hook keys from the SMK (image mode) / SMS (anchor mode)
// with the hook's name as the HKDF info label.
pub trait SuspendStateHook: Send + Sync {
    fn name(&self) -> &str;                    // also the HKDF label
    fn critical(&self) -> bool;                // default false
    fn seal(&self, ctx: &mut SealCtx) -> Result<(), SealError>;
    fn unseal(&self, ctx: &mut UnsealCtx) -> Result<(), SealError>;
}
impl SealCtx<'_> {
    pub fn seal_image(&mut self, plaintext: &[u8]) -> Result<BlobRef, SealError>;
    pub fn seal_anchor(&mut self, plaintext: &[u8]) -> Result<BlobRef, SealError>;
}
impl UnsealCtx {
    pub fn take_image(&mut self) -> BlobOutcome;   // Restored | Missing | Invalid
    pub fn take_anchor(&mut self) -> BlobOutcome;
}

pub fn register_suspend_state_hook(hook: TcbArc<dyn SuspendStateHook>);  // replace-by-name
impl<E: KeyEntropy> SuspendService<E> {
    pub fn seal_image_with_hooks(&mut self, store: &mut dyn ImageStore,
        policy: RecordedPolicy, image: &[u8],
        hooks: &[TcbArc<dyn SuspendStateHook>])
        -> Result<([u8; 16], SealFanoutReport), ServiceError>;
    pub fn seal_image_registered(&mut self, store: &mut dyn ImageStore,
        policy: RecordedPolicy, image: &[u8])
        -> Result<([u8; 16], SealFanoutReport), ServiceError>;
}
pub fn run_unseal_fanout(trusted: &TrustedImage, store: &dyn ImageStore,
    sms: &Secret32, hooks: &[TcbArc<dyn SuspendStateHook>],
    device_resumed: &dyn Fn(&str) -> bool)
    -> Result<UnsealFanoutReport, UnsealFanoutError>;
```

**State-hook contract (design §5).** Drivers and core libraries
whose state does not live in the bulk image (device-internal
state, NVRAM/TPM-resident state, key custody that refuses to ride
on the bulk key alone) register a `SuspendStateHook`. The seal
fan-out runs in reverse registration order after device quiesce,
inside `seal_image_with_hooks`; any seal error aborts the suspend
(`ServiceError::HookSealAborted`) before the writer runs, so an
aborted seal commits no image. State is capped at 64 KiB per hook
per mode (`MAX_HOOK_STATE_LEN`). Hook blobs live in the image's
hook region: a `u32` count, then per blob `u16 name_len ‖ name ‖
u8 mode ‖ u32 sealed_len ‖ ciphertext ‖ tag`, each blob
ChaCha20-Poly1305-sealed under its per-hook key with nonce
`image_id[..12]` and AAD `image_id ‖ mode ‖ name` — a blob copied
to another image, renamed, or re-moded fails verification. The
unseal fan-out runs in forward order from a `TrustedImage`, after
the device resume fan-out: **every blob is AEAD-opened into
staging before any hook's `unseal` runs**, so a tampered blob for
a `critical` hook aborts the fan-out before a single callback,
and a tampered blob for a non-critical hook reaches it only as
`BlobOutcome::Invalid` (no bytes — the hook must refuse and
re-establish). A hook whose device did not resume (the
coordinator's `device_resumed` predicate over the `device_pm`
resume report) is skipped, not failed. Anchor-mode blobs are
bound to the SMS epoch: after a rotation they no longer open and
surface as `Invalid`, which anchor hooks treat as the
re-establish signal (design §5.2 rule 2).

**Key hierarchy (design §3.1).** A per-epoch *slot master secret*
(SMS, 32B) is wrapped once per enrolled factor into a slot record;
each image draws a fresh per-image key (SMK, 32B) wrapped under
`HKDF-SHA256(SMS, "narf-suspend/slot-epoch" ‖ epoch)`, so an
epoch's material can never unwrap another epoch's images and
rotation invalidates every previous wrapping in one move. Image
and manifest keys are HKDF leaves under the SMK
(`"narf-suspend/image"`, `"narf-suspend/manifest"`); per-hook keys
derive as `"narf-suspend/hook/" ‖ name` (image mode) and
`"narf-suspend/hook-anchor/" ‖ name` (anchor mode) — the seam the
state-hook registry (design §5) consumes. Key generation draws
**only** from `narf-crypto`'s seed-grade key-material surface
(crypto §3.2) and refuses — `ServiceError::EntropyUnavailable`,
no fallback, no partial epoch — when no healthy seed-grade source
exists. Sealing draws the same way for every policy, OFF included.

**Image format (design §3.3).** On the pre-configured suspend
partition, byte ranges via `ImageStore` (production: `BlockStore`
over a registered partition device behind `narf-block`'s
`BlockDeviceSync`): a 4 KiB header page, then the tag manifest
(page-padded), the hook region (the state-hook registry's sealed
blobs; length 0 for a hookless seal), then the image in 1 MiB
AEAD chunks. The header page's
*preamble* is plaintext claims — magic `NARFSUS1`, format version,
image id, SMS epoch, recorded-policy level code, policy epoch,
the epoch's slot records, the SMK wrap nonce and wrapped SMK, in
that order — and is believed for nothing but factor selection.
The page's final 72 bytes are the *sealed body* (chunk count,
image length, hook region length, manifest root) sealed under the
manifest key with the entire preamble as AAD: any tampered
preamble byte — the recorded policy above all — fails the header
seal wholesale. Each chunk is ChaCha20-Poly1305-sealed under the
image key with nonce `0u32 ‖ chunk_index` and AAD
`image_id ‖ chunk_index`; the manifest root is a SHA-256 Merkle
root over the chunk tags. The governing policy is therefore the
*recorded* one, authenticated, never the machine's current
configuration (design §10.3). OFF-policy images run the identical
machinery under a published derivation (`off_policy_sms`): the
format stays uniform and the header honestly records OFF.
Slot records also persist outside images in the partition's slot
area (`SlotArea`, design §10.2) — the secret-free mirror the
resume environment finds slots through; its codec is strict and
total (caps before allocation, trailing garbage refused).

**TPM custody anchor (design §8.3, #1002).** `TpmAnchor`
implements `KeyCustodyAnchor` over the TPM extension surface's
transport seam (`narf-drivers-tpm::devfs_bridge::TpmTransport`;
production construction reads the platform's registered
transport, and no registered transport means the anchor does not
exist — a TPM-less machine's other factors are unaffected, and
the anchor's failures are `AnchorError::Unavailable`, never a
service-wide refusal or a silent policy fallback). *Wrap* seals
the SMS as caller-supplied data in a KEYEDHASH object
(`sensitiveDataOrigin` CLEAR) under a regenerated owner storage
primary; the object's `authPolicy` is a PolicyPCR digest over
PCRs `[0,1,2,3,4,5,6,7,9,10]` in the SHA-256 bank, computed
through a trial session from the TPM's own PCR_Read composite
(TPM 2.0 Library Part 3 §23.7). *Unwrap* regenerates the primary,
loads the object, and satisfies the policy in a fresh policy
session whose Unseal carries `continueSession = 0`; PCR drift
since sealing is the TPM's `TPM_RC_POLICY_FAIL`, surfaced as
`AnchorError::Refused`, and every other failure — tampered blob
parts, malformed params, wrong-epoch context — is the single
no-oracle `AnchorError::Failed`. The slot `params` record the
selection and the wrap-time SMS epoch, and a slot that names any
other selection is `Failed` before the TPM sees it; the anchor's
monotonic epoch source is the NV counter index `0x0150_0003`,
advanced only by `TPM2_NV_Increment`. Under a token+TPM policy the two
factors' slots compose through the recorded slot set — each
factor alone unwraps only its own wrapping of the SMS — and the
TPM anchor is an alternative anchor under a TPM-only policy,
never a requirement.

**TPM lifecycle (design §8.3/§4.3, #1003).** `TpmLifecycle`
is the anchor's lifecycle surface over the same transport
seam. *Power sequencing:* a suspend that used the anchor ends
its TPM conversation with `TPM2_Shutdown(TPM_SU_STATE)`,
issued after the image is durable (design §4.3 step 6); if the
state-saving shutdown fails, the lifecycle falls back to
`TPM2_Shutdown(TPM_SU_CLEAR)` and reports the continuity loss
rather than hiding it. The resume environment opens with
`startup_for_resume`, which asks for the saved state and
reports the outcome class — `Restored` (saved state restored,
PCRs continuous with the suspend), `Fresh` (no saved state:
dirty power loss or a CLEAR shutdown; the TPM starts with
`TPM_SU_CLEAR` and slots sealed against the pre-suspend
measurements refuse), or `AlreadyStarted` (an earlier boot
stage started the TPM; the lifecycle never issues a second
Startup against a running TPM). Classification follows the
Part 3 §9.3 response policy by format-one base code, the same
decode the production `narf_tpm` startup path folds on.
*Clear invalidation:* `TPM2_Clear` (Part 3 §24.4) mints a new
storage primary seed and flushes the owner hierarchy's NV
indices, so every sealed slot dies at `Load` and the epoch
counter reads `Absent` through the lifecycle's `epoch_state`
(which distinguishes `Present` / `Uninitialized` / `Absent`
where the anchor's `epoch()` collapses them). Nothing re-seals
or resurrects: re-advancing the epoch after a Clear provisions
a new counter under the new seed, and slots from before the
Clear stay dead even when the new counter reaches the same
number — the seed, not the number, was their life. NV
undefine/re-define surgery alone moves only the accounting
and is not an invalidation event. *DA lockout accounting*
(Part 1 §19): the anchor's `Refused` bucket is unchanged, but
the lifecycle attributes the anchor's recorded response code
(`classify_refusal`: policy / lockout / auth), reads the TPM's
own counters (`TPM_PT_LOCKOUT_COUNTER`, `TPM_PT_MAX_AUTH_FAIL`,
and the recovery intervals), and exposes the lockout reset as
an operator act. The resume rule the accounting supports: on
a lockout refusal the TPM factor is not retried within the
attempt — the TPM counts authValue failures, while policy
failures are never counted, and the epoch counter is
`TPMA_NV_NO_DA`, so neither the anchor's refusals nor its
epoch traffic can deepen a lockout. Boot/resume-environment
wiring of these two call points is the resume lane's
remainder, as with the anchor itself.

**Policy (design §10; lane P8, #1006).** The policy engine lives
in `suspend_service::policy` and administers the `RecordedPolicy`
record above. It names anchor *kinds* only — the token, TPM, and
passphrase anchors register into its rules by kind as their lanes
land — and it owns five things: the policy store, the level
algebra and floor, the enrollment / re-enrollment flows, the
composition rules, and recorded-policy enforcement at resume.

```rust
// suspend_service::policy (design §10).
pub enum TokenVerification { TouchOnly, TouchAndPin }  // §4.5 / decision 1
pub enum TokenAbsent { Defer, AbandonImage }          // §4.9
pub struct PolicyConfig {
    pub level: PolicyLevel, pub floor: PolicyLevel, pub policy_epoch: u64,
    pub token_verification: TokenVerification,
    pub recovery_slot_default: bool, pub token_absent: TokenAbsent,
}
pub struct PolicyStore { /* the running system's current PolicyConfig */ }
impl PolicyStore {
    pub fn provision_fresh_install(&mut self, svc: &mut SuspendService<E>,
        install: FreshInstall) -> Result<RecordedPolicy, PolicyError>;
    pub fn change_level(&mut self, svc: &mut SuspendService<E>,
        change: PolicyChange) -> Result<RecordedPolicy, PolicyError>;
    pub fn reenroll(&mut self, svc: &mut SuspendService<E>,
        factors: FactorSet) -> Result<RecordedPolicy, PolicyError>;
    pub fn enroll_recovery(&mut self, svc: &mut SuspendService<E>,
        anchor: &dyn KeyCustodyAnchor) -> Result<SlotRecord, PolicyError>;
    pub fn seal(&self, svc: &mut SuspendService<E>,
        store: &mut dyn ImageStore, image: &[u8])
        -> Result<[u8; 16], PolicyError>;
    pub fn validate_current(&self, svc: &SuspendService<E>)
        -> Result<(), PolicyError>;
}
pub fn validate_slot_set(level: PolicyLevel, slots: &[SlotRecord])
    -> Result<(), PolicyError>;
pub fn factor_plan(recorded: &RecordedPolicy, slots: &[SlotRecord])
    -> FactorPlan;   // PublishedOff | AnyOf{kind, recovery} | Composition{recovery}
pub fn open_with_policy(store: &dyn ImageStore,
                        anchors: &[&dyn KeyCustodyAnchor])
    -> Result<OpenedImage, ServiceError>;
// Composition primitive on the service itself (design §8.5): the
// SMS is XOR-split across two factor groups — every anchor in a
// group wraps that group's share, one slot record per factor —
// inside custody, so the secret never leaves Secret32.
impl<E: KeyEntropy> SuspendService<E> {
    pub fn enroll_composition(&mut self, group_a: &[&dyn KeyCustodyAnchor],
        group_b: &[&dyn KeyCustodyAnchor])
        -> Result<Vec<SlotRecord>, ServiceError>;
    pub fn rotate_epoch_composition(&mut self,
        group_a: &[&dyn KeyCustodyAnchor],
        group_b: &[&dyn KeyCustodyAnchor]) -> Result<u64, ServiceError>;
}
```

The decided rules are structural, not advisory (decision sheet,
2026-10-26). **Levels and floor:** ranks are OFF < PASSPHRASE <
TOKEN = TPM (peer single-hardware-factor levels: presence on a
carried token vs binding to the measured boot chain) < TOKEN+TPM;
no flow may set a level below the admin floor, and a floor the
current level violates cannot be provisioned. **Defaults:** the
fresh-install level is TOKEN when at least two tokens enroll,
else PASSPHRASE — OFF is never a default, and the only path into
OFF is a `PolicyChange` carrying an explicit `OffConfirmation`
(the UI shows §10.1's OFF sentence verbatim first). A token level
requires **two distinct tokens** (the §4.2 backup mandate;
distinctness is judged on slot params, in which every anchor
embeds its credential identity); the default token verification
for a token-only machine is touch+PIN, touch-only being an
explicit choice and the default under TOKEN+TPM. A passphrase
recovery slot is offered at enrollment and defaults ON for the
first epoch. **Composition:** TOKEN+TPM slots are XOR *shares*
of the SMS, one per factor (the §8.5 shape P6a proved at the
anchor layer; chained-slot storage is this record set plus the
recorded level) — resume must recover one share from each group
and recombine; either group alone yields nothing, and P1's raw
single-anchor open fails its header seal on a share. **Slot-set
shape** (`validate_slot_set`, applied before sealing and before
any resume unwrap): each level's primary kinds must be present
at their mandated counts, a passphrase slot is the one permitted
addition to a hardware-factor level (the any-of recovery slot),
any other foreign kind is a violation, and a duplicated
(kind, params) record is not a second factor. **Recorded policy
governs:** `open_with_policy` first checks that the image's own
slot set realizes its recorded level — an image whose only
satisfiable path is weaker than its record refuses
(`PolicyMismatch`) *before any anchor is invoked* — then
satisfies the level's factor plan in full; the machine's current
configuration is never consulted, and an enrolled recovery slot
is the only alternate path (a slot recorded at seal time, not a
runtime fallback). S3/s2idle remain permitted at every level
(decision 5): they write nothing to disk; the RAM exposure is
documented in `S3_RAM_EXPOSURE_NOTE`, and the restrict toggle is
deferred (#1008), not built.

**Seams, deliberately minimal.** `parse_claims` / `OpenedImage`
are the resume environment's entry surface (it also consumes
`decode_hook_region` + `TrustedImage::read_hook_region` to stage
hook blobs); `RecordedPolicy` is what the policy engine
administers. This section specifies the service, the format, the
custody contract, the state-hook contract, and the policy
engine. The resume environment that consumes the reader pipeline
is specified next.

#### Resume environment (S4 resume)

The early context of design §6 (`power/src/suspend_service/resume.rs`
+ `early_blk.rs`). It stands up before any restored state is
trusted, and its whole interface is one function:

- `attempt_resume(store, anchors, prompt) -> Result<VerifiedResume, ResumeRefusal>`
  drives the normative trust order of design §6.2: parse the
  header claims (`parse_claims`); announce the attempt under the
  *claimed* policy through the `ResumePrompt` seam (production:
  `ConsolePrompt` over the early console) — claims are announced
  as attempts, never as facts; satisfy the recorded policy
  through the `KeyCustodyAnchor` seam (OFF via the published
  derivation; a wrapped image via the first anchor whose kind
  matches an enrolled slot and whose unwrap succeeds — the first
  successful unwrap decides, and there is no fallback between
  policy paths); verify the whole image (`verify_all`); only
  then mint the handoff value.
- `VerifiedResume` is the only output restored state may be built
  from. It wraps the pipeline's `TrustedImage`, so chunk delivery
  re-verifies against the manifest at read time, and exposes the
  authenticated policy record, image/chunk extents, the
  authenticated hook-region length, and the per-hook key
  derivation the state-hook registry consumes at unseal.
- `ResumeRefusal` classes exist for boot routing: `NoImage`
  (header magic mismatch — the ordinary cold-boot case),
  `UnsupportedVersion`, `FactorUnavailable` (no provided anchor
  implements a kind the recorded policy needs; never a cue to
  try a weaker policy), `FactorRefused` (matching anchors all
  refused or failed), `AuthenticationFailed` (one class for SMK
  unwrap, header seal, manifest, and chunk failures — the resume
  path is not an oracle for which check failed), and `Service`
  (structural/store failures, carried verbatim). On every
  refusal, no part of the image has been delivered to anyone.

The image is read through the **early block reader**
(`early_blk.rs`, design §6.3): a polled, read-only virtio-blk
reader for the pre-scheduler context — one device, one queue,
one request in flight, no interrupts — because the running block
layer is part of what a resume restores. Its surface:

- `EarlyTransport`, the hardware seam: 32-bit register accesses
  over the virtio-mmio window (VirtIO 1.2 §4.2.2) plus DMA byte
  copies into the queue window. All queue memory crosses this
  seam as little-endian byte accesses.
- `PolledBlkReader::open(transport, dma_base, dma_len)` performs
  the §2.1 handshake accepting only `VIRTIO_F_VERSION_1`, programs
  queue 0 in the DMA window, and reads the §5.2.4 capacity.
  Legacy-version devices, non-block devices, refused features,
  unusable queues, and zero capacity are typed `EarlyBlkError`
  refusals; completion and reset polls are bounded, so a wedged
  device is a `Timeout` refusal, never a hang. The reader
  implements `ImageStore` offset-generally and refuses writes:
  the resume side only ever reads ciphertext.
- Transport scope: virtio-mmio. A PCI common-config front end
  slots behind `EarlyTransport` without touching the
  queue/request core; it is a named follow-on, as is boot wiring
  (partition discovery, early window mapping, calling
  `attempt_resume` from the boot path).

#### Suspend service — token resume ceremony (S4 token, issue #1001)

Landed by P5: the FIDO token anchor and the ceremony the resume
environment drives for token-factor policies,
`suspend_service::token_anchor`.

- `TokenAnchor<P: HidPipe, R: RandomSource, U: TokenUserInterface>`
  is the production `KeyCustodyAnchor` of kind token (code 1),
  built on P3's `narf-ctap2` `Client`. `HidPipe` is the
  transport seam: production binds it to the resume
  environment's polled HID path; fixtures bind it to P3's
  fixture authenticator. `TokenUserInterface` is the ceremony's
  user seam — progress lines out, PIN in (as zeroizing bytes);
  `ConsoleTokenUi` is the production binding (polled console,
  masked echo, empty entry = abandon).
- Slot record framing (params, version 2): version byte, then
  credential id length (u16 LE) and id, then a fresh 32-byte
  salt1 for the hmac-secret derivation, then the enrolled
  credential's ES256 public key (64 bytes, X ‖ Y). The blob is
  nonce(12) ‖ ciphertext(32) ‖ tag(16): the epoch SMS
  AEAD-wrapped (ChaCha20-Poly1305) under
  HKDF-SHA256(slot output, `"narf-suspend/token-slot"` ‖ epoch
  LE), with the epoch and credential id as AAD. The hmac-secret
  output is never stored or logged; the SMS is reachable only
  through a completed ceremony. Version-1 params (no public
  key) refuse as malformed — no assertion could be verified
  against them — never as a downgrade to unverified derivation.
  The AEAD shape and AAD are unchanged by the verification
  work (SEC-C1, #1285).
- Ceremony (unwrap): derive the slot output through P3's
  `derive_slot_output` (PIN protocol ONE; `uv` required exactly
  when a PIN is in play), which verifies the assertion's ES256
  signature against the slot params' public key, requires UP,
  and requires UV when a PIN is in play, before returning any
  output — then open the blob. A failed verification is
  `AnchorError::Failed`, like any other proof/framing failure.
  mapping is part of the contract: `CTAP2_ERR_PIN_INVALID`
  re-asks, announcing the authenticator's own remaining-retry
  count (read back via `getPinRetries`) — PIN retry state is
  the token's, never replicated locally; `PIN_BLOCKED` /
  `PIN_AUTH_BLOCKED` refuse; `NO_CREDENTIALS` /
  `INVALID_CREDENTIAL` refuse so the resume driver tries the
  next enrolled slot (backup tokens — any enrolled credential
  resumes, not just the primary); transport timeouts are
  `Unavailable`; everything else, including AEAD-open failure,
  is `Failed`, with no per-cause oracle.
- Policy posture (decided 2026-10-26): touch+PIN is the
  default for token-only policies (`TokenPinMode::TouchAndPin`);
  touch-only is the explicit enrollment-time choice. Abandoning
  the PIN prompt refuses the slot — the ceremony never
  downgrades to a weaker factor.
- `resume_with_token(store, pipe, rng, ui, config, prompt)` is
  the presence-aware driver: a successful connect runs
  `attempt_resume` with the connected anchor; a failed connect
  runs it with none, so a token-policy image with no
  authenticator present refuses as `FactorUnavailable` — never
  the OFF path.
- Enrollment: an anchor built by `TokenAnchor::from_client`
  carrying an enrolled credential id wraps the epoch SMS when
  `SuspendService::enroll` calls it (credential creation and
  the ≥2-distinct-credential rule are P3's `enroll_token` path,
  unchanged). Resume-side anchors are unwrap-only: `wrap`
  without an enrolled credential fails.

#### Passphrase anchor (S4 floor and recovery slot)

The Argon2id passphrase factor of design §9
(`power/src/suspend_service/passphrase.rs`, issue #1004),
behind the same `KeyCustodyAnchor` seam (`AnchorKind::Passphrase`,
code 5):

- `PassphraseAnchor::wrap` records a slot whose params block is
  `version ‖ flags ‖ memory ‖ time ‖ lanes ‖ salt[32]` and whose
  blob is a ChaCha20-Poly1305 wrap of the SMS under
  `Argon2id(passphrase, salt, params)` (version 0x13, 32-byte
  output, via the workspace's `argon2` crate — the LUKS2
  binding), with the SMS epoch and the full params block bound
  as AAD. Salt and wrap nonce are drawn from the service's
  seed-grade entropy seam; without it, wrap is
  `AnchorError::Unavailable` — no degraded slot is ever minted.
- `PassphraseAnchor::unwrap` derives at the slot's *recorded*
  parameters (the floor is not hardware-bound, design §9.2) but
  only inside the anchor's `PassphrasePolicy` window: caps
  mirror the LUKS2 unlock policy (1 GiB / 16 passes / 64 lanes)
  as a resume-environment exhaustion bound, floors are the
  anti-downgrade bound. Out-of-window records refuse
  (`Refused`) before the passphrase is requested and before any
  KDF work runs. A wrong passphrase, a wrong combiner secret,
  and a tampered blob or params block are the single class
  `Failed` — no oracle.
- The design §9.1 operating point is memory 512 MiB, lanes 4,
  time cost calibrated at enrollment to the ~2 s target
  (`calibrate_time_cost`); the calibrated set is what the slot
  records. `argon2id_kdf` is the single derivation entry point,
  validated byte-for-byte against the RFC 9106 §5.3 vector.
- The §9.3 UEFI combiner is an anchor option, default off:
  with a machine secret configured, the KEK is
  `HKDF(KEK_pass ‖ machine_secret)`, the slot records a
  combiner flag (never the secret), and a combiner slot
  refuses where the secret is not presented. Provisioning and
  reading the UEFI variable is platform integration, not part
  of this surface.
- `change_passphrase(service, old_anchor, old_params,
  new_anchor)` replaces a slot in place: the old anchor must
  unwrap the existing record (proof of the current
  passphrase), the replacement enrolls, and only then is the
  old record revoked — a failure leaves the old slot intact.
- `resume_with_passphrase(store, anchors, prompt, delay)`
  wraps `attempt_resume` with the §9.4 floor discipline:
  retries only `FactorRefused`, exponential backoff
  (`backoff_millis`: 1 s doubling, 60 s cap) between attempts
  through the `ResumeDelay` seam (production: `MonotonicDelay`
  on the monotonic clock), the attempt count held in RAM only,
  and after `MAX_RESUME_PASSPHRASE_FAILURES` (10) refusals the
  cold-boot offer is announced (image retained) and the
  refusal returned. Other refusal classes return immediately —
  a tampered image is never retried into an oracle.
- Passphrase entry is the `PassphraseSource` seam (production:
  `ConsolePassphraseSource`, early console, no echo,
  1024-byte cap), called inside `unwrap` so the resume
  prompt's attempt/fact ordering is preserved.

### 3.4 Thermal

Two layers, one registration path.

**Generic registry** (`power/src/thermal.rs`): zones with warn/crit
bands (millidegrees C), `ThermalEvent` publication on the
`power.thermal` bus topic, and the cooling devices. A crossing is a change
against the band the last reading was in, so a trip point that moves across the
temperature is crossed as well.

There are two kinds of zones:
- `register_bound_zone` (the ACPI zones): only the devices that a trip point's
  own list names are driven. `manage_zone` ports Linux's `step_wise` governor:
  with each reading above the trip point a device goes one of its `max_state`
  steps further, one back while the temperature falls, and is let go once it
  falls below. Every other fan stays under the control of its hardware.
- `register_zone` (Devicetree zones, whose `cooling-maps` are not read yet): on
  a crossing the installed `CoolingPolicy` (default `StepPolicy`: Normal → 0,
  Warm → 128, Critical → 255) drives every registered `CoolingDevice`.
  LINUX-GAP: Linux drives only what `cooling-maps` names.

A device gets the highest level anyone asks for, and is not driven before
someone does. One task at a time drives the devices (`cdev->lock`), after the
registry lock is released: an ACPI fan evaluates AML, which may sleep. A request
that finds a drive in progress is carried out by it. `record_temp`,
`manage_zone`, `set_cooling_level` and `register_cooling_device`, which brings a
late device to the level of the others, are therefore for task context.
`unregister_cooling_device` waits for a drive in progress.

```rust
pub fn init();   // create registry + install StepPolicy; safe to call
                 // more than once — re-init clears the zone tables
pub fn register_zone(cap: &Cap<Thermal, Grant>, name: &str,
                     warn_milli: i32, crit_milli: i32)
    -> Result<u32, ThermalError>;
pub fn register_bound_zone(..) -> Result<u32, ThermalError>;   // same arguments
pub struct TripReading<'a> { pub trip: u8, pub devices: &'a [String],
                             pub throttle: bool, pub trend: Trend }
pub fn manage_zone(zone: u32, trips: &[TripReading<'_>]);
pub fn register_cooling_device(cap: &Cap<Thermal, Grant>,
    dev: Arc<dyn CoolingDevice>) -> Result<(), ThermalError>;
pub fn unregister_cooling_device(cap: &Cap<Thermal, Grant>,
    dev: &Arc<dyn CoolingDevice>) -> Result<bool, ThermalError>;
    // Linux thermal_cooling_device_unregister: the same Arc leaves the
    // registry (a hot-removed hwmon fan); Ok(false) if absent.
pub fn record_temp(zone: u32, milli_c: i32)
    -> Result<ThermalState, ThermalError>;
pub fn set_zone_warn(zone: u32, warn_milli: i32) -> Result<(), ThermalError>;
    // Linux thermal_zone_set_trip_temp: firmware moved the trip.
pub fn set_cooling_level(level: u8) -> Result<(), ThermalError>;
pub fn resume_cooling() -> Result<(), ThermalError>;
    // (#916, #1223): drivers/platform's platform-thermal device_pm entry
    // drives every device to its level again on resume. Each device's
    // cached power state is dropped first, so one that firmware powered
    // off across S3 is driven back on instead of skipped as already-on.
pub fn current_cooling_level() -> Option<u8>;   // asked of all devices, by the
    // governor on a crossing or by set_cooling_level
pub fn read_temp(zone: u32) -> Result<i32, ThermalError>;
pub fn zone_count() -> usize;
pub fn zones_snapshot() -> Vec<(String, i32, ThermalState)>;
pub fn subscribe(reg: &Cap<TopicRegistry, Read>)
    -> Result<Subscriber<ThermalEvent>, ThermalError>;
pub fn install_active_cooling<P: CoolingPolicy>(
    cap: &Cap<Thermal, Grant>, policy: P) -> Result<(), ThermalError>;

pub trait CoolingDevice: Send + Sync + core::fmt::Debug {
    fn name(&self) -> &'static str;
    fn set_level(&self, level: u8);   // 0 = off, 255 = max
    fn max_state(&self) -> u8 { 1 }   // steps from off to full
    fn acpi_path(&self) -> Option<&str> { None }   // what _ALx may name
    fn reset_cached_power(&self) {}   // default no-op; AcpiFan drops its cached on/off flag
}
```

**ACPI layer** (`power/src/acpi_thermal.rs`): the single ACPI
thermal implementation. It owns zone modelling — `enumerate()`
(ThermalZone nodes ∪ `PNP0C0F` devices, deduplicated), the full
trip-point table (`_CRT`/`_HOT`/`_PSV`/`_AC0..=_AC9`/`_TC1`/`_TC2`)
and `classify()` precedence (ACPI 6.5 §11.4). `drivers/platform`
carries no zone model of its own (#910). Temperature and trip-point
objects are evaluated as ACPI objects in either firmware shape — a
Method returning deciKelvin or a Name holding it (the common DSDT
shape for `_CRT`/`_PSV`/`_ACx`); a methods-only read silently
produces an empty trip table (#986). A trip point counts only between 2180 and
4480 deciKelvin (`acpi_trip_temp`), `_CRT` only above 2732
(`acpi_thermal_get_critical_trip`).

The bridge between the layers is the only registration/sampling path:

```rust
// power::acpi_thermal — crit ← _CRT | i32::MAX, warn ← the passive
// trip | the first active trip | i32::MAX; zones whose _TMP does not
// evaluate skipped; registration failures logged, never swallowed.
pub fn register_with_generic_registry(cap: &Cap<Thermal, Grant>) -> usize;
pub fn sample_all() -> usize;  // evaluate _TMP, record_temp per bridged zone,
                               // then drive the processors' passive level
pub async fn monitor();        // the zones' work, in a stackful task
pub fn queue_check_all();
pub fn resume();               // thermal_zone_device_resume, acpi_thermal_complete
pub fn processor_passive_level() -> u8;   // last level driven to processors

impl ThermalZone {
    // _PSL as Linux's acpi_evaluate_reference: a non-empty Package of
    // object references, else empty.
    pub fn passive_cooling_list(&self) -> PassiveCoolingList;
    // The passive trip, when the zone passively cools processors
    // (Linux acpi_thermal_init_trip): _TC1, _TC2 and _TFP | _TSP
    // evaluate, _PSV is a temperature, _PSL lists devices.
    pub fn processor_passive_trip_milli_c(&self) -> Option<i32>;
    // _AC0, _AC1, .. with the devices of _AL0, _AL1, .., up to the first
    // that is no temperature or lists no device.
    pub fn active_trips(&self) -> Vec<ActiveTripPoint>;
    pub fn critical_trip_milli_c(&self) -> Option<i32>;   // _CRT
    // _TZP, and _TFP | _TSP for a zone with a passive trip, in ms.
    pub fn polling_delays(&self) -> Delays;
}

// power::thermal — the level the installed policy asks for in a state.
pub fn policy_level(zone: u32, state: ThermalState, milli_c: i32) -> Option<u8>;
```

**Composition order (load-bearing).** `thermal::init()` runs from
power's `thermal-registry` initcall at **Stage::PostCore**, before
the Stage::Subsys producers register into it (#907):
`drivers/platform`'s `acpi-thermal` initcall calls the bridge and
spawns the single `monitor()` task; its `acpi-fan`
initcall registers `AcpiFan` cooling devices. Both producers log
registration failures; the fan log prints "no PNP0C0B fans
discovered" only when discovery genuinely found none.

**When a zone is read** (Linux `monitor_thermal_zone`, `acpi_thermal_notify`):
once after registration, after a resume, when an ACPI fan registers, and on
`Notify (zone, 0x80)`; 0x81 first reads the temperatures of the valid passive and
active trip points again, 0x82 their device lists. It is polled only at the rates the firmware gives: every `_TFP` / `_TSP` while at or
above the passive trip, else every `_TZP`, a delay above 1 s rounded to a whole
second. Without them there is no timer. A zone whose passive delay is above its
polling delay is refused, as in Linux. A `_TMP` that fails is tried again after
250 ms and then after delays that grow by half; past 120 s the zone is given up
until the next notification or resume. `_TMP`, the trip points and the fans run
in the monitor's own-stack task with interrupts on and neither the bridge's nor
the registry's lock held.

**Order at registration** (`acpi_thermal_aml_dependency_fix`,
`acpi_thermal_probe`): `_CRT`, `_HOT`, `_PSV`, `_ACx` and `_TMP` are evaluated
once, then `_SCP (0)` selects active cooling, and only then are the trip points,
`_TMP` and `_TZP` read for use. The `thermal` module's parameters work from the
command line: `thermal.act`, `.crt`, `.psv`, `.tzp`, `.off`. LINUX-GAP: the
quirks for the AOpen i915GMm-HFS and Gigabyte 7ZX boards are not applied by
themselves.

**Critical temperature.** The reading that reaches a valid `_CRT` logs it and
asks for an orderly protection shutdown
(`orderly::hw_protection_shutdown("Temperature too high", 0)`, Linux
`thermal_zone_device_critical` with its default of no forced power-off). A
`_TMP` of 0 or 0xFFFFFFFF is no reading. `_HOT` shuts nothing down; LINUX-GAP:
Linux sends an ACPI netlink event there and at `_CRT`. LINUX-GAP: a Devicetree
zone at its critical trip does not shut down.

Processors are passively cooled by the zones bound to them, and by no
other (Linux `acpi_thermal_should_bind_cdev`: a cooling device is bound to
a trip only when the trip's device list names it). The bridge marks a
zone as cooling processors when `processor_passive_trip_milli_c()` is
`Some`; each pass of the monitor takes, for each such zone, the level the installed
policy asks for in the zone's state, and drives
`cpufreq::processor_passive_cooling` (§3.2) with the highest of them when
it changes. A zone with `_PSV` but no `_PSL` — firmware placeholder zones
that report a constant `_TMP` equal to their own `_PSV` are of this shape —
has no passive trip (Linux logs "_PSL evaluation failure") and never
throttles a processor, whatever band the generic registry puts it in.
LINUX-GAP: Linux steps its processor cooling devices with `_TC1` and `_TC2`; the
two policy levels stand in for that.
`_PSL` is read through `narf_aml`'s strict evaluator, which returns
package elements naming devices as their paths.

### 3.4a Powercap: intel-rapl (x86_64)

```rust
// narf_power::powercap — drivers/powercap/intel_rapl_msr.c over powercap_sys.c
pub enum Defaults { Core, CorePl4, HswServer, SprServer, Amd }   // rapl_ids
pub fn defaults_for(vendor: Vendor, family: u32, model: u32) -> Option<Defaults>;
pub type ReadMsr = fn(u32) -> Option<u64>;                       // rdmsrq_safe
pub fn publish(root: &Arc<Kobject>, defaults: Defaults, read: ReadMsr) -> bool;
pub fn install() -> bool;   // Stage::Late "powercap-intel-rapl", rdmsr_or_gp
```

`/sys/devices/virtual/powercap/intel-rapl` (control type, `enabled` "1")
holds `intel-rapl:0` ("package-0"), its subzones `intel-rapl:0:<hex>`
(core, uncore, dram: the domains whose counter reads non-zero, in that
order) and `intel-rapl:1` (psys); `/sys/class/powercap/<name>` links each.
A zone has `name`, `energy_uj` (0400), `max_energy_range_uj`, `enabled`
(PL1's enable bit, 0 when PL1 is locked) and per power limit whose
register reads `constraint_<i>_{power_limit_uw, time_window_us, name,
max_power_uw}` (long_term, short_term, peak_power on the PL4 parts).
Values are read live and converted as `rapl_unit_xlate` does (energy in
pJ, 15.3 µJ DRAM on the Haswell-server table). AMD families 17h/19h/1Ah get
the package zone from `0xC0010299` / `0xC001029B`, without limits.
LINUX-GAP: NARF programs no RAPL limit, so `enabled`, `power_limit_uw` and
`time_window_us` stores fail as on a locked limit (ENOSYS / ENODATA); only
package 0 is published and the per-core AMD counter is left out (the MSRs
are read on the reading CPU); Silvermont-era Atoms and the Sapphire Rapids
psys layout are not covered.

### 3.4b devfreq

```rust
// narf_power::devfreq — drivers/devfreq/devfreq.c + governor_*.c, thermal/devfreq_cooling.c
pub type DevfreqFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, FsError>> + Send + 'a>>;
pub trait DevfreqDevice { fn target(&self, freq: u64, flags: u32) -> DevfreqFuture<'_, u64>;
    fn get_dev_status(&self) -> Option<DevfreqFuture<'_, DevStatus>>; fn get_cur_freq(&self) -> Option<DevfreqFuture<'_, u64>>; fn exit(&self); }
pub struct DevfreqConfig { name, parent: Option<Arc<Kobject>>, opp_table: Arc<OppTable>, profile: DevfreqProfile, governor: String, data: GovernorData }
pub async fn devfreq_add_device(dev: Arc<dyn DevfreqDevice>, cfg: DevfreqConfig) -> Result<TcbArc<Devfreq>, FsError>;
pub async fn devfreq_remove_device(df: &TcbArc<Devfreq>) -> Result<(), FsError>;
pub trait Governor { name, attrs, flags,
    get_target_freq<'a>(&'a self, g: &'a DevfreqGuard<'a>, hint: u64) -> DevfreqFuture<'a, u64>,
    event_handler<'a>(&'a self, df: &'a TcbArc<Devfreq>, GovEvent) -> DevfreqFuture<'a, ()> }
pub async fn devfreq_{add,remove}_governor(..);  pub async fn devfreq_{suspend,resume}();
pub fn devfreq_recommended_opp(table: &OppTable, freq: &mut u64, flags: u32) -> Result<Opp, OppError>;
impl Devfreq { async lock() -> DevfreqGuard, async update_devfreq, async flush_pending_update, get_freq_range,
    async monitor_{start,stop,suspend,resume}, async update_interval, async {suspend,resume}_device,
    async set_governor, register_{transition,opp}_notifier, qos() }
impl DevfreqGuard { async update_stats, async update_target(hint) }   // devfreq->lock held
pub mod qos { FreqQos, FreqQosRequest, FreqQosType }      // freq_constraints / dev_pm_qos MIN/MAX_FREQUENCY
pub trait CpufreqSource; pub fn set_cpufreq_source(..); pub async fn cpufreq_postchange(first_cpu: u32, new_khz: u32);
```

The `Stage::Subsys` "devfreq" initcall creates `/sys/class/devfreq` and
debugfs `devfreq/devfreq_summary`, and registers `simple_ondemand`,
`performance`, `powersave`, `userspace` and `passive` in Linux link order.
A device is `<parent>/devfreq/<name>` (or `devices/virtual/devfreq/<name>`)
with `name`, `governor`, `available_governors`, `cur_freq`, `target_freq`,
`available_frequencies`, `min_freq` / `max_freq` (user QoS requests, kHz
rounded down / up, 0 lifts the ceiling, clamped to the available OPPs),
`trans_stat` (Linux table, reset by writing 0, `-EFBIG` past a page), and
`polling_interval` / `timer` while the governor has them; `userspace/set_freq`
while `userspace` runs. The frequency is the governor's pick clamped to the
QoS range and the OPPs, set through `target` between PRECHANGE and
POSTCHANGE transition notifiers. `simple_ondemand` polls from an async
delayed work on the freezable `devfreq_wq`; `passive` (immutable) follows a
parent device (required-opps, else table index) or a `CpufreqSource`. A
device with `is_cooling_device` registers a `devfreq-<name>` thermal cooling
device (a max-frequency QoS request per state). An async system-PM hook
runs `devfreq_suspend` / `devfreq_resume` while a device exists.

Locking: `devfreq->lock` is a `narf_lib::mutex::Mutex` held across the
governor's `get_target_freq` and the driver callbacks, which are futures and
may sleep with no spinlock held; `DevfreqGuard` is the held lock. Sysfs
fields, statistics and monitor bookkeeping sit behind an IRQ-safe spinlock
taken only for short copies, never across a callback, so shows never wait
for a driver (`cur_freq` with `get_cur_freq` excepted, as in Linux). Stores
that change the frequency or governor wait through
`narf_filesystem::wait_sync`. Order: `devfreq_list_lock` (async mutex:
add/remove, governor switches, `timer` / `polling_interval`, governor
registration, suspend pass) → device mutex (passive parent before child)
→ leaf spinlocks. A QoS or OPP change only queues a re-evaluation on
`devfreq_wq`;
the next update, that work, or `flush_pending_update` (which the
`min_freq` / `max_freq` stores call before returning) applies it.
LINUX-GAP: NARF drives no devfreq-capable hardware (no SoC GPU, memory
controller, bus monitor, interconnect, and no driver for the SCMI
performance domains of devices), so no device registers outside
kernel tests and `/sys/class/devfreq` stays empty; `cpufreq_policy`
installs no `CpufreqSource`, so a CPU-following passive
device fails with `-EPROBE_DEFER`; class devices have no `power/` group;
`/sys/class/devfreq-event` is absent (no event provider).

### 3.4c Intel's thermal interrupt (x86_64)

`power/src/therm_throt.rs`, Linux `drivers/thermal/intel/therm_throt.c`.

```rust
pub fn init() -> bool;                       // the `thermal-throttle` initcall (Stage::Late)
pub struct ThresholdHooks { core: Option<fn(u64)>, package: Option<fn(u64)>,
    package_rate_control: Option<fn() -> bool> }   // platform_thermal_notify and so on
pub fn set_threshold_hooks(hooks: ThresholdHooks);
```

An Intel CPU with `X86_FEATURE_ACPI` and `X86_FEATURE_ACC` interrupts when it
begins to throttle because of its temperature (PROCHOT) and when it stops, for
itself and, with `X86_FEATURE_PTS`, for its package. With `int_pln_enable` on the
command line it does so for its power limit as well (`X86_FEATURE_PLN`). The
interrupt is the thermal LVT entry's: vector 0xfa, `TRM` in `/proc/interrupts`. Its
handler (`intel_thermal_interrupt`) asks for the HWP notification (§3.2), then for
the core and then for the package.

- **Firmware first.** The entry is read on the boot CPU before the APIC is set up
  (`therm_lvt_init`). Where firmware had it as an SMI and has TM1 on, every CPU gets
  firmware's value back, and the kernel hears of none of these events
  (`intel_init_thermal`).
- **Counts.** `/sys/devices/system/cpu/cpu<N>/thermal_throttle/` has
  `core_throttle_count`, `core_throttle_max_time_ms` and
  `core_throttle_total_time_ms`, the same three for `package_`, and with
  `int_pln_enable` `core_power_limit_count` and `package_power_limit_count`. A CPU
  that is more than 10 degrees below its limit when the handler runs had a short
  spike. It is counted, and nothing more.
- **While the CPU is hot** a work on it reads the temperature once a second
  (`throttle_active_work`). It clears the PROCHOT log bit and no other
  (`thermal_clear_package_intr_status`). When the average of the last three readings
  is hotter than the one before, the log says that the CPU is throttled, at most
  every five minutes. The work ends with the first reading that is cooler than at the
  interrupt, with no PROCHOT since the last one, and the log says so if it said the
  other.
- **Thresholds.** Whoever sets the temperature thresholds of a CPU hears of them
  through its hooks, in the interrupt.
- **One CPU for the package.** With `X86_FEATURE_DPTI` the interrupts of a package go
  to the first of its CPUs that comes online, instead of to every one
  (`enable_directed_thermal_pkg_intr`). The hardware has 15 ms to acknowledge it. If it
  does not, every CPU gets them, for good. When that CPU goes offline, another one of
  the package takes them over, or if that fails every one gets them. They are not
  directed while the machine sleeps, but for suspend-to-idle, and after it shuts down.
- **CPU hotplug and sleep.** This is a step of `narf_scheduler::cpu_hotplug`,
  registered before that of cpufreq. A CPU that goes offline masks the entry, and its
  works and its directory go (`thermal_throttle_offline`). The counts stay. A sleep
  other than suspend-to-idle does the same with every CPU but the boot CPU. After any
  sleep each CPU, the boot CPU too, has its registers written again.
- **Locks.** A CPU's counts are under a lock of their own, which its handler takes. It
  is not held while a call to another CPU is waited for, and what such a call runs
  does not take it. The timer wheel's locks are taken inside it.

A machine without these features has no handler and no directory, and none of its
registers is touched.

### 3.5 Runtime PM for devices

```rust
pub trait RuntimePm {
    /// State-preserving quiesce. Use for S1 / retention-class
    /// suspends where device registers stay powered. Driver may
    /// stop processing but does not need to save/restore state.
    async fn quiesce_freeze(&mut self, target: SuspendTarget) -> Result<(), PmError>;

    /// Power-loss quiesce. Use for S3 / S4 / D3-cold where device
    /// power is removed. Driver must save what it needs to
    /// reinitialise on `resume`. The corresponding `resume` runs the
    /// full bring-up sequence, not just an unblock.
    async fn quiesce_reset(&mut self, target: SuspendTarget) -> Result<(), PmError>;

    async fn resume(&mut self)  -> Result<(), PmError>;
    fn latency_hint(&self) -> Duration;
}
```

Drivers implementing `RuntimePm` can be autosuspended after an
idle timeout, with wake on the next request. Gated behind
`Cap<Device, PmControl>`.

The implemented autosuspend controller is `runtime_pm`, a port of Linux
`drivers/base/power/runtime.c`:

```rust
pub enum RpmStatus { Active, Resuming, Suspended, Suspending }
pub enum RpmError { Again, Busy, Access, Invalid, InProgress, NotPermitted, Failed, Cancelled }
pub enum RpmOk { Done, Already, Queued }
pub type RpmFuture<'a> = Pin<Box<dyn Future<Output = Result<(), RpmError>> + Send + 'a>>;

pub trait RuntimePmOps: Send + Sync {           // dev_pm_ops runtime half
    fn runtime_suspend(&self) -> RpmFuture<'_>;
    fn runtime_resume(&self) -> RpmFuture<'_>;
    fn runtime_idle(&self) -> RpmFuture<'_>;     // default Ok
}
pub trait RpmEnv: Send + Sync {                  // pm_wq + suspend_timer + clock
    fn now_ns(&self) -> u64;
    fn queue_work(&self, dev: TcbArc<RuntimePmDevice>);
    fn arm_timer(&self, dev: TcbArc<RuntimePmDevice>, expires_ns: u64);
}
pub struct SchedulerEnv;                          // executor tasks + timer wheel
pub struct ManualEnv;                             // fake clock for tests

impl RuntimePmDevice {
    pub fn new(name: &str, ops: Option<Arc<dyn RuntimePmOps>>,
               parent: Option<TcbArc<RuntimePmDevice>>, env: Arc<dyn RpmEnv>) -> TcbArc<Self>;
    pub fn set_active(&self) -> Result<(), RpmError>;     // while disabled
    pub fn set_suspended(&self) -> Result<(), RpmError>;
    pub fn enable(&self);
    pub async fn disable(self: &TcbArc<Self>);
    pub async fn barrier(self: &TcbArc<Self>);               // pm_runtime_barrier
    pub fn ignore_children(&self, enable: bool);
    pub async fn forbid(self: &TcbArc<Self>) -> Result<RpmOk, RpmError>;
    pub fn set_forbidden_active(&self) -> Result<(), RpmError>;
    pub fn allow(self: &TcbArc<Self>);
    pub async fn use_autosuspend(self: &TcbArc<Self>, use_it: bool);
    pub async fn set_autosuspend_delay(self: &TcbArc<Self>, delay_ms: i32);
    pub fn mark_last_busy(&self);
    pub fn get_noresume(&self);
    pub fn put_noidle(&self);
    pub async fn get_sync(self: &TcbArc<Self>) -> Result<RpmOk, RpmError>;
    pub async fn resume_and_get(self: &TcbArc<Self>) -> Result<RpmOk, RpmError>;
    pub fn get(self: &TcbArc<Self>) -> Result<RpmOk, RpmError>;          // + async resume
    pub fn get_if_active(&self) -> Result<bool, RpmError>;
    pub fn put(self: &TcbArc<Self>) -> Result<RpmOk, RpmError>;          // + async idle
    pub async fn put_sync(self: &TcbArc<Self>) -> Result<RpmOk, RpmError>;
    pub fn put_autosuspend(self: &TcbArc<Self>) -> Result<RpmOk, RpmError>;
    pub fn request_idle / request_resume / request_autosuspend(self: &TcbArc<Self>) -> Result<RpmOk, RpmError>;
    pub async fn idle / suspend / autosuspend / resume(self: &TcbArc<Self>) -> Result<RpmOk, RpmError>;
    pub fn autosuspend_expiration(&self) -> u64;
    pub fn state(&self) -> RpmState;
    pub async fn run_work(self: &TcbArc<Self>);      // pm_runtime_work (called by the env)
    pub fn timer_fn(self: &TcbArc<Self>);            // pm_suspend_timer_fn (called by the env)
}
pub async fn active_auto(dev: &TcbArc<RuntimePmDevice>) -> (RpmActiveRef, Result<RpmOk, RpmError>);
```

Semantics follow `rpm_idle` / `rpm_suspend` / `rpm_resume` exactly:
`rpm_check_suspend_allowed` order (runtime_error → disabled → usage →
active children → pending resume → already suspended), autosuspend
expiry `last_busy + delay` with the timer re-armed while `last_busy`
moves, transient (`Again`/`Busy`) versus sticky callback errors, deferred
resume of a suspending device, `RPM_ASYNC` requests carried out by the
environment's work item, and the parent rules: a child's resume holds a
usage reference on its parent and resumes it first (failure is `Busy`),
an active child counts in its parent's `child_count`, and a completed
child suspend queues an idle check on the parent. `put_autosuspend` marks
the device busy, as in current Linux. The state lock is never held across
an await: callbacks run unlocked and synchronous callers park on a waker
list. Dropping a future while its device callback runs records the sticky
`Cancelled` error and wakes every waiter. `disable()` can retire this
abandoned transition because the owned callback future has already been
dropped; it preserves the uncertain transitional status and error rather than
claiming a hardware power state. Stale work/timers cannot restart the disabled
device. `set_active`/`set_suspended` while disabled clear the error after the
caller independently establishes that hardware state.
`state()` also samples saturating `active_time_ns` and `suspended_time_ns`
without waking the device. Time counts only while runtime PM is enabled;
only `Suspended` contributes to suspended time, and transitions or failures
contribute to active time. Disabled intervals are excluded, with no double
counting across snapshots, transitions or nested enable/disable. `RpmActiveRef` is the RAII
`get_sync … put_autosuspend` pair.

`runtime_pm_pci` is the PCI bus layer (`pci_pm_runtime_*`):

```rust
pub trait PciPmIo: Send + Sync { power_state, set_power_state, save_state,
                                 restore_state, delay_ms (async) }
pub struct EcamPciPm;                              // bus::pci helpers, type-0 header
pub trait PciPlatformPm: Send + Sync { d3cold_supported, power_off, power_on }
pub struct PciRuntimePm;                           // RuntimePmOps around a driver
impl PciRuntimePm { pub fn save_state(&self) -> Result<(), PciError>; pub fn current(&self) -> PciTarget; }
pub fn register_pci_device(name, cap, device, driver, platform, env) -> Result<PciRuntimeNode, RpmError>;
pub fn register_with_io(name, io, driver, platform, parent, env) -> Result<PciRuntimeNode, RpmError>;
pub fn bridge_node(bridge: &BusDevice, env: &Arc<dyn RpmEnv>) -> Option<TcbArc<RuntimePmDevice>>;
```

Suspend runs the driver's `runtime_suspend`; on success, unless the driver
saved state itself (`PciRuntimePm::save_state`) or left the function out
of D0, the layer saves config state and moves the function to D3hot (10 ms
async settle), then to D3cold when a `PciPlatformPm` can remove power.
NARF evaluates no AML (§8.3), so no in-tree platform offers D3cold.
Resume powers the function up (platform power-on, D0, settle), refuses an
all-ones function, restores state, then runs the driver's
`runtime_resume`. An unbound function only saves/restores and stays in D0.
`register_pci_device` leaves the new device as `pci_pm_init` and probe do
(active, enabled, forbidden, probe reference held) and parents it on a
shared node per upstream bridge, which is active and forbidden like an
unbound Linux bridge. The older `DeviceRuntimePm` registry above remains
the bare suspend/resume fan-out without usage counting.

`pcie_pme::handle_request` answers the PME messages of `narf_bus::pcie_pme`
(`pcie_pme_handle_request`): it finds the function with the requester ID, or the
conventional PCI functions below the root port or PCIe to PCI bridge that spoke
for them. A function whose PME status is set gets a wakeup event and a resume
request, its PME goes off, and the PME poll list drops it.

`acpi_pm_domain::AcpiCompanion` is the general ACPI PM domain (Linux v7.4
`drivers/acpi/device_pm.c`, `acpi_general_pm_domain`) of a platform, I2C or SPI
device. Its driver calls it at the places where the domain runs in Linux:
`attach` before the probe (`acpi_dev_pm_attach`, power on), `detach` after the
unbind (power off), `suspend(wakeup, Wake)` after the driver's runtime or late
callback (`acpi_dev_suspend`: arm the wake GPE, then the deepest state that the
target sleep state and `_SxD` / `_SxW` allow), `resume` before the driver's
(`acpi_dev_resume`: D0, then the GPE off), `needs_resume` for a device that is
runtime-suspended before a sleep (`acpi_dev_needs_resume`). `fix_up_power` is
`acpi_device_fix_up_power`: `_PS0` for a device without `_PSC` and power
resources, which counts as on. `power_off` puts the device into D3cold. The
`power/acpi` tests cover each of these against a firmware model.

`runtime_pm_sysfs` is the device `power/` group of
drivers/base/power/sysfs.c (`pm_runtime_attr_group` plus the
`CONFIG_PM_ADVANCED_DEBUG` files): `runtime_status`, `control` (rw),
`runtime_active_time`, `runtime_suspended_time`, `autosuspend_delay_ms`
(rw; EIO without autosuspend), `runtime_usage`, `runtime_active_kids`,
`runtime_enabled` and `async`. A PCI function's `async` is its
`device_pm::device_async_suspend_enabled` ("enabled" / "disabled", stores
`device_set_async_suspend`, `-EINVAL` otherwise). A group for an owner
without a bus device reads "disabled" and refuses "enabled" with
EOPNOTSUPP. Formats and store parsing are Linux's.

```rust
pub trait RuntimePmSysfs { fn sysfs_state(&self) -> RpmSysfsState;
    fn set_runtime_auto(&self, auto: bool) -> Result<(), FsError>;
    fn set_autosuspend_delay_ms(&self, ms: i32) -> Result<(), FsError>; }
pub struct CoreRpm { pub device: TcbArc<RuntimePmDevice>, pub driver_policy: bool }
pub fn populate_group(power: &Kobject, resolve: Resolve);   // owner resolved per access
pub fn register(addr: BusAddr, rpm: &TcbArc<RuntimePmDevice>);  // register_pci_device, driver_pm
pub fn claim_policy(rpm: &TcbArc<RuntimePmDevice>);             // driver-owned control files
pub fn install();                                            // every PCI function's power/
```

Over a `RuntimePmDevice`, `control` runs `allow` / `forbid_nowait` and the
delay store `set_autosuspend_delay_nowait`: the policy and usage count change
at once, the resume or idle check Linux runs inside the store is queued
(`RPM_ASYNC`), so a store never runs a device callback. A PCI function with
no owner shows a never-enabled device: `unsupported`, times 0, `control`
"on" (`pci_pm_init` forbids); a store of "auto" is recorded and shown, and
carries into the owner that registers later (`register` runs `allow` on it,
dropping the probe's forbid reference), as Linux's `dev->power.runtime_auto`
survives the bind — a driver that forbids after registering still wins. A
driver that publishes its own policy files (the Intel GPU) claims the policy:
the generic stores return EBUSY and its group replaces the generic files.

`pcie_aspm_param::install()` publishes `/sys/module/pcie_aspm/parameters/policy`
(0644) as `pcie_aspm_get_policy` prints it, "[default] performance powersave
powersupersave \n": NARF leaves link ASPM as firmware set it, Linux's
`default` policy with the OS not in control (`aspm_disabled`), so every write
fails with EPERM as `pcie_aspm_set_policy` does then.

### 3.5a PCI bus layer of system sleep

```rust
// narf_power::pci_pm — Linux pci_bus_type.pm (drivers/pci/pci-driver.c)
pub enum PciState { D0, D1, D2, D3Hot, D3Cold, Unknown }   // pci_power_t order
pub trait PciSleepIo: Send + Sync { pmc, read_pmcsr, write_pmcsr, save_state,
    restore_state, delay_us, /* with defaults: */ read_command, suspend_ptm,
    resume_ptm, clear_root_pme_status, clear_command, disable_enabled_device,
    reenable_device, wait_for_secondary_bus, port_power }
pub struct EcamSleepIo;                 // bus::pci::pme registers + bus::pci_state
pub trait PciPlatformWake: Send + Sync {   // platform_pci_* (drivers/pci/pci.c)
    fn set_wakeup(&self, enable: bool) -> i32;                  // acpi_pci_wakeup
    fn wakeup_valid(&self) -> bool { false }                    // pci_acpi_setup
    fn power_manageable(&self) -> bool { false }
    fn set_power_state(&self, state: PciState) -> i32 { -ENODEV }
    fn get_power_state(&self) -> PciState { PciState::Unknown }
    fn refresh_power_state(&self) {}
    fn choose_state(&self, may_wakeup: bool, d3cold_allowed: bool) -> Option<PciState> { None }
    fn bridge_d3(&self) -> bool { false }                       // acpi_pci_bridge_d3
    fn need_resume(&self, bridge: bool, may_wakeup: bool) -> bool { false } // acpi_pci_need_resume
    fn storage_d3(&self) -> bool { false }                      // StorageD3Enable
}
// narf_power::pci_acpi — drivers/pci/pci-acpi.c
pub struct AcpiPciPlatform;             // impl PciPlatformWake
impl AcpiPciPlatform {
    pub fn new(endpoint: &Cap<BusDeviceCap, Write>, device: BusDevice) -> Option<Arc<Self>>;
    pub fn with_pm(pm: Arc<AcpiPm>, platform: Cap<Power, Grant>, device: BusDevice,
                   segment: u16, root_bus: u8, hops: &[u8]) -> Option<Arc<Self>>;
    pub fn companion(&self) -> Option<&Arc<AcpiDevice>>;
}
// narf_power::acpi_device_pm — drivers/acpi/{power,device_pm,wakeup,scan,sleep}.c
pub trait AcpiFirmware: Send + Sync { devices, exists, evaluate, execute, power_resource,
    setup_gpe_for_wake, setup_block_gpe_for_wake /* default false */, enable_gpe,
    disable_gpe, set_gpe_wake_mask, disable_all_gpes }
pub struct DeviceWakeup { valid, gpe_device: Option<String>, gpe, sleep_state,
    resources, prepare_count, enable_count }
pub struct Firmware;                    // strict AML + narf_acpi::gpe_wake
pub struct AcpiPm;                      // struct acpi_device PM state + power resources
impl AcpiPm {
    pub fn new(fw: Arc<dyn AcpiFirmware>) -> Self;
    pub fn firmware() -> Arc<AcpiPm>;
    pub fn device(&self, path: &str) -> Option<Arc<AcpiDevice>>;  // scan + acpi_bus_init_power
    pub fn acpi_device_sleep_wake(&self, dev, enable, sleep_state, dev_state) -> i32;
    pub fn acpi_enable_wakeup_device_power(&self, dev, sleep_state) -> i32;
    pub fn acpi_disable_wakeup_device_power(&self, dev) -> i32;
    pub fn acpi_device_wakeup_enable(&self, dev, target_state) -> i32;  // __acpi_device_wakeup_enable
    pub fn acpi_device_wakeup_disable(&self, dev);
    pub fn acpi_pm_set_device_wakeup(&self, dev: Option<&AcpiDevice>, enable: bool) -> i32;
    pub fn acpi_device_get_power / acpi_device_set_power / acpi_bus_init_power /
           acpi_device_update_power;
    pub fn acpi_dev_pm_get_state(&self, dev, may_wakeup, target) -> Result<(u8, u8), i32>;
    pub fn acpi_pm_device_sleep_state(&self, dev, may_wakeup, d_max_in) -> i32;
    pub fn acpi_dev_pm_get_state_irq(&self, dev, may_wakeup, wake_irq, target)
        -> Result<(u8, u8), i32>;               // dev->power.wakeirq at S0
    pub fn acpi_pm_device_sleep_state_qos(&self, dev, may_wakeup, wake_irq,
        no_power_off, d_max_in) -> i32;         // PM_QOS_FLAG_NO_POWER_OFF: D2 cap
    pub fn acpi_enable_wakeup_devices / acpi_disable_wakeup_devices(&self, sleep_state);
    pub fn acpi_enter_sleep_state_prep / acpi_sleep_prepare(&self, sleep_state) -> i32;
    pub fn acpi_power_off_prepare(&self);
    pub fn acpi_device_power_add_dependent(&self, adev, key: u64, resume: DependentResume) -> i32;
    pub fn acpi_device_power_remove_dependent(&self, adev, key: u64);
    pub fn dependent_count(&self, resource: &str) -> usize;
    pub fn acpi_turn_off_unused_power_resources(&self);   // only after acpi_bus_scan
    pub fn acpi_add_pm_notifier(&self, adev, func: WakeNotify);  // + AML Notify handler
    pub fn acpi_remove_pm_notifier(&self, adev);
    pub fn acpi_pm_notify(&self, path, value) -> bool;      // acpi_pm_notify_handler
    pub fn acpi_ev_implicit_notify(&self, gpe: u32) -> bool; // ACPI_GPE_DISPATCH_NOTIFY
    pub fn acpi_bus_scan(&self);                          // acpi_scan_init's PM part
}
pub type DependentResume = Arc<dyn Fn() + Send + Sync>;  // pm_request_resume
pub unsafe fn acpi_power_off(slp_typ_a: u8, slp_typ_b: u8);   // x86_64
pub fn acpi_target_system_state() -> u8;
// narf_power::pci_acpi — drivers/acpi/pci_irq.c
pub struct PciIrq { pub gsi: u32, pub level: bool, pub active_low: bool }
pub fn acpi_pci_irq_lookup(endpoint: &Cap<BusDeviceCap, Write>, device: BusDevice,
                           pin: u8) -> Option<PciIrq>;   // _PRT walk + link _CRS,
    // else acpi_pci_link_allocate: _PRS, penalties (acpi_isa_irq_penalty,
    // acpi_irq_pci_sharing_penalty), _SRS of an IRQ / Extended IRQ
    // descriptor in the _PRS sense (shared when level), kept per link
pub fn acpi_pm_start(state: u8);  pub fn acpi_pm_end();
pub struct AcpiPmTransition;          // begin(state) .. Drop = acpi_pm_end
pub struct PciDevPm;                    // struct pci_dev's PM fields
impl PciDevPm {
    pub fn new(cap: Cap<BusDeviceCap, Write>, device: BusDevice) -> Arc<Self>;  // + pci_pm_init
    pub fn find(device: &BusDevice) -> Option<Arc<Self>>;       // of a function set up before
    pub fn with_io(cap, device, io, platform, power_manageable) -> Arc<Self>;
    pub fn pci_save_state(&self) -> i32;
    pub fn pci_restore_state(&self);
    pub fn pci_forget_saved_state(&self);                       // pci_load_saved_state(NULL)
    pub fn acpi_storage_d3(&self) -> bool;                      // + force_storage_d3
    pub fn pci_set_power_state(&self, state: PciState) -> i32;
    pub fn pci_enable_wake(&self, state: PciState, enable: bool) -> i32;
    pub fn pci_wake_from_d3(&self, enable: bool) -> i32;
    pub fn pci_prepare_to_sleep(&self) -> i32;
    pub fn pci_target_state(&self, wakeup: bool) -> PciState;
    pub fn pci_pme_active(&self, enable: bool);
    pub fn pci_pme_restore(&self);
    pub fn pci_update_current_state(&self, state: PciState);
    pub fn pci_pm_power_up_and_verify_state(&self);
    // current_state, state_saved, wakeup_prepared, pme_support, device_may_wakeup
}
pub struct PciSystemPm;                 // DevicePmOps around a driver's DevicePmOps
pub fn register_pci_driver_pm(name: &str, pci: Arc<PciDevPm>,
                              driver: TcbArc<dyn DevicePmOps>) -> TcbArc<PciSystemPm>;
// narf_power::pci_bus_pm: the same callbacks for every other function
pub fn start();                         // Stage::Late: a PciDevPm for every function
```

`pci_bus_pm` gives the bus layer to every PCI function whose driver does not
use `PciSystemPm` (a registration with `DevicePmOps::handles_pci_power`).
`attach()` runs before each fan-out (suspend, s2idle, and the freeze and
poweroff of hibernation). It gives each function a registration of the bus in
front of all others in `device_pm` (`set_bus_entries`), ports first. The
driver's registration is its child, so in each phase of a suspend the driver
runs first and the function after it, and in each phase of a resume the other
way round. A driver needs no change for it: it finds its function in D0 with
its configuration in every callback. `prepare` clears `state_saved` and
`skip_bus_pm`, so a driver may call `PciDevPm::find(..)` and `pci_save_state`
in its suspend to keep the power of its function to itself. The kinds:

| Function | Sleep |
| --- | --- |
| PCIe port or event collector (not with `pcie_ports=compat`) | `narf_bus::pcie_port::{suspend_services, resume_noirq_services, resume_services}`, saved, D3 with `bridge_d3` |
| with a registration of a driver | saved, `pci_prepare_to_sleep`; left alone when the driver put it into a low-power state |
| without one: no driver, or one that has no PM callbacks in Linux either (`cxgb4`, `enic`) | bus mastering off, saved, stays in D0 (`pci_pm_default_suspend`) |
| without one, but its driver put it into a low-power state through `driver_pm` | left alone, its ports may enter D3 |
| without one, but Linux has callbacks for its driver, and it still masters the bus | left alone in D0, its ports too |
| display class with a driver | the driver's; its ports stay in D0 while it is in D0 |

`bridge_d3` (`pci_bridge_d3_possible`, `pci_bridge_d3_update`): a root,
upstream or downstream port may enter D3 when the BIOS is from 2015 or later
and the board is not on Linux's list, a hot-plug port only when `_OSC` gave
hot-plug to the system and `acpi_pci_bridge_d3` agrees (`_S0W`, `_PR0`/`_PS0`,
the root port's `HotPlugSupportInD3`) or it is Intel Thunderbolt;
`pcie_port_pm=off|force` decides for all. Every function below it must be
allowed into D3cold and, when it may wake the system, signal PME from there.
In suspend-to-idle a function that stays in D0 is not touched on either way
(`pm_suspend_no_platform`), and its port stays in D0. A port that comes out of
D3cold waits for the functions below it (`pci_bridge_wait_for_secondary_bus`);
when they do not come up, they are disconnected and nothing touches their
power again. `pci_fixup` holds the quirks that change a function's sleep: D3hot
and D3cold delays, `PCI_DEV_FLAGS_NO_D3`, PME states that do not work, and
`amd_rp_pme_suspend` for the USB4 routers of Rembrandt, Phoenix and Hawk Point.
It also has `quirk_apple_poweroff_thunderbolt`, which cuts the power of the
Cactus Ridge controller of a Mac in S3 and S4 by methods of the firmware.
The firmware may shorten both delays (`pci_acpi_optimize_delay`: `_DSM`
functions 8 of the host bridge and 9 of the function). The fixups that write
registers again after a sleep run from `narf_bus::pci_fixup`, for every function
with or without a driver, at the two places of `pci_pm_resume_noirq` and
`pci_pm_default_resume`.

`PciDevPm::new` reads PMC once (`pm_cap`, `pme_support`, D1/D2) and runs
`pci_pm_init`'s tail: a PME-capable function becomes wakeup-capable
(`bus/` §3.16) with PME off, a function found outside D0 is powered up,
and `current_state` is read back. Helpers return Linux's int (0, a
positive "not done", or a negative errno). `pci_restore_state` writes the
last snapshot whenever one exists, as 7.4 does, and clears `state_saved`.

`PciSystemPm` is what `register_pci_driver_pm` puts in the `device_pm`
registry: Linux's `pci_dev_pm_ops`, one callback per phase, around the
driver's callback of the same phase:
- suspend / poweroff: `state_saved` and `skip_bus_pm` cleared, the driver.
  suspend_late / poweroff_late: the driver. suspend_noirq / poweroff_noirq:
  the driver (an error ends the callback; a driver that left the function
  in a low-power state unsaved skips the bus layer), then `pci_save_state`
  (`narf_bus::pci_state`: the header, the PCI Express capabilities, MSI, MSI-X)
  unless the driver saved, and `pci_prepare_to_sleep` (`pci_target_state`,
  `pci_enable_wake`, the D-state with its 10 ms settle; wake undone if that
  fails); suspend_noirq then marks a D0 function's state unknown.
- resume_noirq / restore_noirq: `pci_pm_default_resume_early` (power up:
  PMCSR 0 plus the settle, state read back, restore, `pci_pme_restore`),
  then the driver. resume_early: the driver. resume / restore: the standard
  config again if still saved, `pci_enable_wake(D0, false)`, then the driver.
- freeze: `state_saved` cleared, the driver; freeze_noirq: the driver, then
  save unless the driver did; no D-state change.
- thaw_noirq: power up, restore, the driver; thaw: the driver.
- `pci_dev_pm_ops` has no freeze_late, thaw_early or restore_early: in those
  phases the core calls the driver, and the PCI layer does nothing.

`platform_pci_set_wakeup` is the optional `PciPlatformWake`; without one it
succeeds, as Linux's `acpi_pci_wakeup` does with no wake-capable ACPI
device on the path. `PciDevPm::new` uses a `DeferredAcpiPciPlatform`
(`new(cap, device) -> Arc<Self>`, `resolved()`, `resolve_pending()`,
`pending_count()`): `AcpiPciPlatform::new` as soon as the delegated Power
grant (§3.3b) is installed — at once, or from `install_authority` for a
driver that probed before the platform's `Stage::Late` composition (Linux
sets the companion up at device add), which then also runs
`pci_acpi_setup`'s wake half — and no ACPI platform until then.
`pci_sysfs_acpi::companion(device) -> Option<String>` is the function's own
namespace path (`ACPI_COMPANION`), under the same grant (`None` without it).
`AcpiPciPlatform` needs an ACPI PCI root covering the function: its
companion and those of the upstream bridges and host bridge
are matched once by `_SEG`/`_BBN`/`_ADR`; `set_wakeup` is `acpi_pci_wakeup`
(the companion's `acpi_pm_set_device_wakeup` when it can wake, else the
nearest upstream one, `acpi_pci_propagate_wakeup`), i.e.
`__acpi_device_wakeup_enable(adev, acpi_target_system_state())`: wake power
resources on, `_DSW(1, target, 3)` (else `_PSW(1)`), one `acpi_enable_gpe`
reference; the disable runs the GPE disable, `_DSW(0, 0, 0)` and the
resources off. After `pci_pm_init`, `pci_acpi_setup` makes a function whose
companion can wake wakeup-capable and disables its wakeup. `AcpiPm` scans a
namespace device on first use (`_PS0`/`_PR0` power manageable, `_PRx`/`_PSx`
states, D3cold when `_PR0` and `_PR3` are populated, `_PRW` GPE / sleep
state / reference-counted power resources sorted by resource order, then
`_DSW(0,0,0)`) and initializes its power state as `acpi_bus_attach` does, one
device at a time (`acpi_scan_lock`). The count of a power resource and its `_ON`
or `_OFF` change under a sleeping mutex of the resource (`resource_lock`), the
prepare and enable counts of the wakeup devices, with what they run, under
another one (`acpi_device_lock`, `acpi_wakeup_lock`); a mutex that is not free
for a minute is `-EBUSY`, where Linux waits without a limit. A
`_PRW` whose first element is `{GPE block device, index}` is extracted with
`gpe_device` set, but `setup_block_gpe_for_wake` fails (Linux 7.4 installs no
ACPI0006 block: `acpi_install_gpe_block` has no caller), so the device is not
wake-capable and no FADT GPE of that number is touched. A power resource
keeps its dependents (`acpi_device_power_add_dependent`: the `_PR0` resources
of a power-manageable companion; `pci_acpi_setup` adds the PCI function when
its companion can wake, through `PciPlatformWake::power_add_dependent`, a
deferred platform at resolution); `__acpi_power_on` of a resource with more
than one dependent calls each one's `pm_request_resume` (`PciDevPm::
pm_request_resume`, the runtime-PM owner's request). `acpi_turn_off_unused_
power_resources` (reverse registration order, on and unreferenced → `_OFF`)
acts only after `acpi_bus_scan` scanned every namespace device, since NARF
scans on demand; `acpi_pm_end` then runs it too. The DMI quirk list that
skips it is not ported. `pci_acpi_setup` also adds the companion's PM
notifier (`PciPlatformWake::add_pm_notifier`, `acpi_add_pm_notifier` with
`pci_acpi_wake_dev`): an AML `Notify(dev, 2)` reaches `acpi_pm_notify_handler`
through `narf_aml::sync::register_notify_handler`, and an SCI GPE without
`_Lxx`/`_Exx` notifies every scanned device whose valid `_PRW` names it
(`acpi_device_pm::acpi_ev_implicit_notify`, called by the platform's GPE
dispatch). `PciDevPm::pci_acpi_wake_dev` ends PME polling, clears a latched
PME_Status (not in D3cold), reports `pm_wakeup_event(dev, 100)` and calls
`pm_request_resume`. No wakeup source exists for ACPI devices, so
`pm_wakeup_ws_event(adev->wakeup.ws, ..)` has no target.
`acpi_target_system_state()` is S3 while `suspend` runs its device phases
(x86_64, `acpi_suspend_begin` … `acpi_pm_end`), S4 during a platform-mode
hibernation's freeze/snapshot/thaw and again for its poweroff phase
(`acpi_hibernation_begin`, `hibernation_platform_enter`), and S0 otherwise
(s2idle and power-off included, as in Linux).
`nonboot_cpu::disable_nonboot_cpus` waits, for at most `pm_freeze_timeout`,
until no other task runs a firmware method and lets none begin
(`narf_aml::sync::stop_evaluations`); else the suspend fails with `-EBUSY`. NARF
runs `_PTS`, `_SST`, `_WAK` and the LPS0 methods with the other CPUs parked,
Linux with them running, and a task asleep in a method on a parked CPU would
hold the method's mutex against them. `enable_nonboot_cpus` ends it.
Platform power states follow `drivers/pci/pci.c`: `pci_target_state` asks
`platform_pci_choose_state` for a power-manageable function (`None` /
unknown is D3hot; `set_d3cold_allowed` is sysfs `d3cold_allowed`), D3cold
is D3hot through PMCSR then `pci_platform_power_transition(D3cold)`
(`acpi_pci_set_power_state`: `_REG` disconnect, `_PS3`, the D0 resources
dropped), other low-power states PMCSR then the platform's transition (a
failed one returns the native result), `pci_power_up` runs
`platform_pci_set_power_state(D0)` first, `pci_update_current_state`
trusts a platform D3cold, and `pci_pm_init` syncs a D0 function's platform
state. A PME-capable function has `pme_poll`; `pci_pme_active` puts it on
the PME poll list, scanned every `PME_TIMEOUT_MS` (1 s) by one task while
the list is not empty: `pci_pme_list_scan` checks every listed function that
is runtime-suspended (`set_runtime_suspended`) outside D3cold with
`pci_pme_wakeup` (`pci_check_pme_status`, `pm_wakeup_event(dev, 100)`, the
`set_resume_request` callback). New: `pci_platform_power_transition`,
`pci_refresh_power_state`, `set_d3cold_allowed`, `pme_poll`,
`on_pme_list`, `set_runtime_suspended`, `set_resume_request`,
`pci_check_pme_status`, `pci_pme_wakeup`, `pci_pme_list_scan`,
`pme_list_len`, `PME_TIMEOUT_MS`. `runtime_pm_pci::link_pci_dev_pm(&node,
Some(&dev_pm))` makes a function's runtime-PM node its owner:
`pm_runtime_suspended` is the node's `RPM_SUSPENDED`, `pm_request_resume`
(poll-list PME, ACPI wake notify, power-resource dependent) queues the node's
resume, runtime suspend runs `pci_runtime_suspend_wake(target)`
(`__pci_enable_wake(dev, target, pci_dev_run_wake(dev))`, undone if the
transition fails) and runtime resume `pci_runtime_resume_wake`
(`__pci_enable_wake(dev, D0, false)`); `note_runtime_state` keeps
`current_state` in step. New: `set_runtime_pm`, `pm_runtime_suspended`,
`pm_request_resume`, `pci_dev_run_wake`, `pci_acpi_wake_dev`.
Every `PciDevPm` is registered by address for the `bus->self` walks:
`pci_no_d1d2()` (own `set_no_d1d2` quirk or the parent bridge's; D1/D2
support masked at `pci_pm_init`, D1/D2 requests ignored, a platform D1/D2
choice becomes D3hot), `set_no_d3` (`PCI_DEV_FLAGS_NO_D3`: D3 requests
ignored), a function left in D0 by `suspend_noirq` sets its parent bridge's
`skip_bus_pm`, and a bridge entering D3cold marks every function on its
secondary..subordinate buses D3cold (`__pci_bus_set_current_state`). A D3hot
exit without No_Soft_Reset runs `pci_dev_wait(PCIE_RESET_READY_POLL_MS)`
(Command register until not all-ones, 1/2/4… ms, `-ENOTTY`; failure leaves
the function D3cold and `pci_power_up` `-EIO`); `PciSleepIo::read_command`
defaults to ready. Direct-complete is the `device_pm` prepare phase
above: `PciSystemPm::prepare` refuses it when `pci_dev_need_resume` says that
the function cannot stay as it is, and `complete` runs `pci_pm_complete`.
Not modelled: smart-suspend, RRS Software Visibility and
link retraining in `pci_dev_wait`, the poll list's bridge check, and
`pci_restore_bars`.

### 3.5b PCI interrupt pins

```rust
// narf_power::pci_intx — Linux pdev->irq with request_irq(.., IRQF_SHARED, ..)
impl Intx {
    pub fn request(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice,
        action: IrqAction) -> Option<Intx>;
    pub fn vector(&self) -> u8;
}   // Drop is free_irq
pub fn serve_ports();  // INTx for PCIe ports that cannot send messages
```

`Intx::request` resolves the function's pin (x86_64: `_PRT` through
`pci_acpi::acpi_pci_irq_lookup`; aarch64: the host bridge's `interrupt-map`),
joins or creates the `narf_interrupts::shared_intx::SharedLine` of that line,
installs `action`, and clears Interrupt Disable in the command register. The
handler runs in the domain the action declares, whichever sharer raised the
line, so it returns `IrqStatus::None` when its own device is quiet. A line that
an older driver
routed outside the registry is joined on its vector when its trigger and
polarity match and it has a handler; an exclusive (`oneshot::Line`) owner is
refused.

### 3.6 System transitions

```rust
pub fn reboot() -> !;
pub fn power_off() -> !;
```

On x86_64, `power_off` runs `acpi_power_off_prepare` after the device
shutdown (`acpi_enable_wakeup_devices(S5)`: the wake mask of every ACPI device
whose wakeup power a driver prepared and whose `_PRW` reaches S5; `\_PTS(5)`;
`\_SST(0)`; every GPE disabled), then `acpi_power_off`: interrupts off and
`acpi_hw_legacy_sleep` (WAK_STS and all status cleared, only the wake GPEs
enabled, then SLP_TYP and SLP_TYP | SLP_EN). It evaluates `\_S5_` and writes the
firmware-provided SLP_TYPa/b values to PM1 control. Sleep types are opaque
platform encodings: `(0, 0)` is valid and must not be replaced merely because
it is zero. A legacy `(5, 0)` fallback is used only when `_S5` cannot be
evaluated. PM1 writes preserve every non-sleep control bit. On aarch64,
`power_off` invokes PSCI `SYSTEM_OFF` through the architecture-selected HVC or
SMC conduit. Both entry points halt forever if the platform call unexpectedly
returns. The last step, from `\_S5_` on, runs on the reboot CPU as in
`kernel_power_off` (`migrate_to_reboot_cpu`, below); the caller's CPU does it
itself when that CPU does not take over within 1 s.

`reboot` restarts through `reboot::restart()` (Linux `kernel/reboot.c` +
`native_machine_emergency_restart` / arm64 `machine_restart`).
`reboot::{mode, reboot_type, force, cpu}` start at cold / `acpi` / off / 0
and are set by `reboot=` (`reboot_setup`: `w c h s g`, `s[mp]<cpu>`, `b a k t
e p`, `f`, `panic_` prefix) and `/sys/kernel/reboot/{mode,cpu}` plus x86
`{force,type}` (0644, prefix-matched names, `kstrtobool` / `kstrtouint(.., 0)`,
`EPERM` without `CAP_SYS_BOOT`, `EINVAL`, `ERANGE` past the possible CPUs).
The restart first runs on `cpu` (`migrate_to_reboot_cpu`: a task pinned there
takes over, or the caller restarts itself after 1 s). x86_64 then walks
Linux's chain from `reboot_type` — ACPI reset register (15 ms), keyboard
controller, ACPI again, EFI `ResetSystem`, BIOS, CF9 (`0x0E`, `0x06` warm),
triple fault — writing `0x1234` to `0x472` for a warm reboot; aarch64 calls EFI
`ResetSystem` when runtime services are up, then PSCI `SYSTEM_RESET2` (warm or
soft, when supported) or `SYSTEM_RESET`. LINUX-GAP: no real-mode `bios` reset
(the chain continues to CF9), `force` has no `machine_shutdown` to skip, no DMI
quirks, and `hw_protection` is not published.

`reboot::emergency_restart()` restarts from the calling CPU at once: a
`kmsg_dump(Emergency)`, then the restart method, with no shutdown hook and no
lock to wait for. `reboot::install_panic_restart()`, called early in boot,
makes it the end of a panic: after `panic=N` seconds, in the
`reboot=panic_<mode>` mode if one is set.

Before the platform call every transition runs `system::before_transition()`
— Linux `kernel_shutdown_prepare` / `kernel_restart_prepare`: (1) the
persistent-log flush; (2) the device shutdown hooks (`register_shutdown_hook`,
reverse registration order; NVMe Flush + CC.SHN), NARF's `device_shutdown()`.
`reboot` / `power_off` then run `system::pci_device_shutdown(state)`, the
bound PCI drivers' `shutdown` callbacks (`bus/` §3.15, newest binding first,
`SystemState::Restart` / `PowerOff`); `before_transition` itself still runs
only the hook list.
**No filesystem sync**: Linux `reboot(2)` "doesn't sync: do that yourself
before calling this" — userspace (systemd-shutdown, the `reboot` binary, the
in-tree shell's `reboot` / `poweroff` builtins) syncs and unmounts or remounts
read-only first. A transition requested from interrupt context is refused and
handed to the orderly worker as a kernel power-off; a second concurrent
transition parks.

```rust
// orderly: Linux orderly_poweroff / __hw_protection_trigger
pub fn orderly::orderly_poweroff(reason: OrderlyReason, force: bool) -> bool; // IRQ-safe
pub fn orderly::hw_protection_shutdown(reason: &str, ms_until_forced: u64);   // IRQ-safe
pub fn orderly::run_cmd(cmd: &str) -> Result<(), i32>;      // argv_split + usermode helper
pub async fn orderly::emergency_sync();                      // bounded, EMERGENCY_SYNC_BUDGET_MS
pub fn orderly::sync_report_line(r: &SyncReport) -> String; // "synced X of N filesystem(s) (M failed), ..."
pub type orderly::UsermodeHelper = fn(argv: &[&str], envp: &[&str]) -> Result<(), i32>; // UMH_WAIT_EXEC
pub fn orderly::install_usermode_helper(UsermodeHelper);     // narf_userspace::umh at wait_init
// button: ACPI power button as an input device (Linux acpi_button)
pub fn button::report_power_button() -> PressOutcome;
// sysctl (narf_filesystem::procfs::sys_kernel), Linux kernel/reboot.c poweroff_cmd
/proc/sys/kernel/poweroff_cmd   // 0644 proc_dostring, default "/sbin/poweroff"
```

The orderly worker (spawned by a Stage::Late initcall) serves one request at
a time, as `poweroff_work` does: it runs `kernel.poweroff_cmd` through the
usermode helper (`narf_userspace::umh::call_usermodehelper_exec`: the program
resolved under PID 1's root, root credentials, no parent — reaped by the
kernel — returning once the image is exec'd). If the helper starts,
userspace owns the shutdown and the kernel does nothing more. If it cannot
start and the request is `force`d, the worker runs `emergency_sync()`
(mapped pages, then every filesystem's `syncfs`, then a flush per disk,
bounded by 60 s) and then `system::power_off()`. An unforced request whose
helper fails does nothing more. `force` is sticky across a pending request.
`hw_protection_shutdown` (once per boot) requests a forced orderly power-off
and arms a statically spawned watchdog that forces `power_off()` (no sync)
`ms_until_forced` later if no transition has started. The ACPI power button
reports `KEY_POWER` press + release on its own evdev device; with no reader
open on it (no logind) it requests an **unforced** orderly power-off. No
power-off ever runs in the notifying (IRQ / SCI subscriber) context.

#### 3.6.0a Hibernation power-down (S4 entry)

```rust
pub enum HibernationMode { Platform, Shutdown, Reboot }     // hibernation_mode, /sys/power/disk
pub fn current_hibernation_mode() -> HibernationMode;       // the /sys/power/disk choice, else the default
pub fn set_hibernation_mode(mode: HibernationMode) -> Result<(), ()>; // Platform needs \_S4
pub fn hibernation_mode(s4: Option<(u8, u8)>) -> HibernationMode;
pub fn default_hibernation_mode() -> HibernationMode;       // narf_aml::evaluate_s4()
pub fn hibernation_power_down(mode: HibernationMode) -> !;  // power_down()
pub fn hibernation_runs_poweroff(mode: HibernationMode) -> bool; // Platform only
// narf_aml
pub fn evaluate_s4() -> Option<(u8, u8)>;                    // \_S4_ SLP_TYPa/b, as evaluate_s5
```

The default is Linux's. `Platform` applies where ACPI offers `\_S4`
(`acpi_sleep_hibernate_setup` registers the platform hibernation ops only
then), which is x86_64 only. Otherwise it is `Shutdown`.

`hibernation_power_down` runs once the image is on disk:
- **`Platform`:** `hibernation_platform_enter`'s ACPI half: `\_PTS(4)`,
  then S4's SLP_TYP and SLP_EN through `pm1_enter_sleep`. The caller has
  run the devices' poweroff callbacks, so no shutdown hook runs; only the
  console is flushed. A platform that does not power down falls through to
  S5, as `power_down` does.
- **`Shutdown`:** `power_off()` (`kernel_power_off`) with its device
  shutdown, the devices thawed: the shutdown hooks and the bound PCI
  drivers' `shutdown` callbacks run, the poweroff callbacks do not
  (`hibernation_runs_poweroff` is false). aarch64 always takes this, so
  PSCI `SYSTEM_OFF`.

The hibernation entry runs the poweroff fan-out only for `Platform`. A
`Busy` poweroff callback rolls the hibernation back (Linux `-EBUSY`); any
other failure restores the devices and powers off through `Shutdown`, as
`power_down` falls through when `hibernation_platform_enter` fails.

The wake from S4 is a cold boot. The image's restore belongs to the
resume environment (`power/research/s4-hibernation-plan.md`, lane 8).

#### 3.6.0b Task freezer

```rust
pub const FREEZE_TIMEOUT_MS: u64 = 20_000;                  // freeze_timeout_msecs
pub struct Hooks { pub live: fn() -> Vec<u64>, pub kick: fn(u64) }
pub enum FreezeError { InProgress, Timeout { refusing: Vec<u64> }, WorkqueuesBusy, Wakeup }
pub fn install(hooks: Hooks) -> Option<Hooks>;          // returns the replaced hooks
pub fn freezing() -> bool;                                  // pm_freezing
pub fn try_to_freeze(task: u64, waker: &Waker) -> bool;     // a freeze point
pub fn frozen(task: u64) -> bool;
pub async fn freeze_processes() -> Result<(), FreezeError>;
pub async fn freeze_processes_within(timeout_ns: u64) -> Result<(), FreezeError>;
pub fn thaw_processes();
pub async fn freeze_kernel_threads() -> Result<(), FreezeError>;
pub async fn freeze_kernel_threads_within(timeout_ns: u64) -> Result<(), FreezeError>;
pub fn thaw_kernel_threads();
// narf_scheduler::workqueue
pub fn freeze_workqueues_begin();                           // WQ_FREEZABLE: limit 0
pub fn freeze_workqueues_busy() -> bool;
pub fn thaw_workqueues();
```

`narf_power::freezer` holds the state; `narf-userspace` supplies the tasks.
`install_user_task_hooks` installs the hooks:
- `live`: the registered tasks that have not exited;
- `kick`: a non-delivering signal wake (`fake_signal_wake_up`).

The freeze points are a user task's first poll, before user mode, the
top of the own-stack park loop and `wait4`'s loop, and a user-mode timer
tick: Linux's exit-to-user path, where `get_signal` calls `try_to_freeze`.
In the own-stack model each arch's IRQ tail calls `freeze_on_user_tick`
after the tick's preemption, from the same state a preemption switches
from; the legacy model's tick yields the task to the executor and its poll
gate. A task running in user mode therefore freezes within a tick. Linux's
freezable sleeps are the model for the park-loop points.

`freeze_processes` passes over the live tasks like `try_to_freeze_tasks`:
it kicks each one that is not frozen, then sleeps 1 ms, doubling to 8 ms,
until none remain. After the timeout it thaws everything and names the
tasks that refused. A wakeup event (`pm_wakeup_pending()`) ends it early, as
`Wakeup`.

Only `thaw_processes` ends a freeze. Any other wake, `SIGKILL` included,
finds the task still frozen. An uninterruptible kernel wait (a
synchronous filesystem read, a lock) is not a freeze point. The freezer
waits for the task to leave it, so no frozen task holds a lock that device
freezing or the image writer needs. S3, s2idle and S4 all freeze; the
synchronous S3 and s2idle entries cannot wait and do not.

`freeze_kernel_threads` covers kernel work. NARF's kernel tasks are
executor futures, not threads, so freezable work means the `WQ_FREEZABLE`
workqueues (writeback). `freeze_workqueues_begin` sets each one's active
limit to 0, so new work waits on the inactive list; a freezable workqueue
created during a freeze starts frozen. Work already active runs to
completion, and `freeze_kernel_threads` waits for it on the same timeout
loop. `thaw_workqueues` restores `max_active` and starts the work that
waited.

It also waits until no AML evaluation is in progress
(`narf_aml::sync::evaluating`), as `acpi_thermal_prepare` flushes the thermal
queue and `acpi_pm_freeze` waits for the ACPI events. The tasks that evaluate
AML can be switched out in the middle of a method, and the platform methods
that run next (`_PTS`, a fan's `_FSL`, `_WAK`) could not get a mutex from a
task that no longer runs. LINUX-GAP: an evaluation that another CPU begins
after that wait is not held back.

#### 3.6.0c Hibernation snapshot

```rust
// narf_power::hibernate::snapshot
pub enum SnapshotError { NoMemory { needed: u64, got: u64 }, Grew { copies: u64 } }
pub fn preallocate() -> Result<Prealloc, SnapshotError>;   // hibernate_preallocate_memory
impl Prealloc {                                              // frees its copy frames on drop (swsusp_free)
    pub fn capacity(&self) -> usize;
    pub unsafe fn take(&mut self) -> Result<(), SnapshotError>;  // swsusp_save, in place
    pub fn snapshot(&self) -> &Snapshot;
    pub fn release_spare(&mut self);
}
impl Snapshot {
    pub fn len(&self) -> usize;
    pub fn pfns(&self) -> &[u64];                            // ascending
    pub fn page(&self, i: usize) -> (u64, &[u8; 4096]);
    pub fn release_spare(&mut self);
}
```

`preallocate` runs live:
- it counts the saveable frames (`frame::for_each_saveable_frame` over
  `frame::saveable_ram_ranges`);
- it takes that many free frames plus a margin (1/32 plus 1024) for the
  copies, and marks them in a bitmap so the copy skips them;
- it reserves the frame-number list.

A system with less free memory than it uses fails here with `NoMemory`.
Linux shrinks the page cache first.

`take` runs once the devices are frozen, with interrupts off on the only
CPU running. It copies every saveable frame except the copy frames, in
place in the `Prealloc`, and allocates nothing. Frames in use beyond the
margin fail it with `Grew`.

The restored image resumes above the copy, so the `Prealloc` owned there
still names its copy frames. Dropping it frees them (`swsusp_free`).

The snapshot covers all known RAM, ACPI NVS included. Linux saves only
`E820_TYPE_RAM` and saves NVS separately (`suspend_nvs_save`), with the
same effect. The resume refuses a changed memory map.

#### 3.6.0d Hibernation payload

```rust
// narf_power::suspend_service
pub trait ImageSource { fn len(&self) -> u64; fn is_empty(&self) -> bool; fn read_at(&self, offset: u64, out: &mut [u8]); }
impl ImageSource for &[u8];
SuspendService::seal_source_registered(&mut self, store, policy, image: &dyn ImageSource)
    -> Result<([u8; 16], SealFanoutReport), ServiceError>;
// narf_power::hibernate::payload
pub struct PayloadHeader { pub page_count: u64, pub kernel_virt_base: u64, pub kernel_phys: (u64, u64),
                           pub ram_hash: [u8; 32], pub arch: [u8; ARCH_RECORD_LEN] }   // swsusp_info
impl PayloadHeader { pub fn for_running_kernel(page_count: u64) -> Self; pub fn encode(&self) -> [u8; 4096];
                     pub fn decode(page: &[u8]) -> Result<Self, PayloadError>; }
pub fn ram_layout_hash(ranges: &[(u64, u64)]) -> [u8; 32];
pub trait Pages { fn count(&self) -> usize; fn pfn(&self, i: usize) -> u64; fn page(&self, i: usize) -> &[u8; 4096]; }
pub struct PayloadSource<'a, P: Pages + ?Sized>;   // impl ImageSource
pub const fn frame_table_offset() -> u64; pub const fn pages_offset(n: u64) -> u64; pub const fn payload_len(n: u64) -> u64;
pub fn decode_frame_table(bytes: &[u8], page_count: u64) -> Vec<u64>;
```

The sealed writer reads its plaintext a chunk at a time through
`ImageSource`, reusing one 1 MiB buffer. Slices keep working unchanged.

The hibernation payload is that plaintext:
- a header page: magic `NARFSNAP`, version, page count, the kernel's
  virtual base and physical bounds, the RAM-layout hash, and lane 8's arch
  restore record;
- the frame table, page-padded;
- the pages in table order.

`PayloadSource` streams it from a `Snapshot`.

#### 3.6.0e Hibernation image file

```rust
// narf_power::hibernate::image_file
pub const BLOCK: u64 = 4096;                       // the map unit and the resume_offset unit
pub const MAX_EXTENTS: usize;                      // 169: what one locator block holds
pub struct Extent { pub file_block: u64, pub device_block: u64, pub blocks: u64 }
pub struct Locator { pub file_blocks: u64, pub extents: Vec<Extent> }
impl Locator { pub fn from_map(map: &[u64]) -> Self; pub fn device_block(&self, b: u64) -> Option<u64>;
               pub fn encode(&self) -> Option<[u8; 4096]>; pub fn encode_into(&self, page: &mut [u8; 4096]) -> Option<()>;
               pub fn decode(page: &[u8]) -> Result<Self, LocatorError>; }
pub struct ExtentStore<D: ImageStore>;             // impl ImageStore: the file after its locator block
pub enum ImageFileError { NoMount, NoDevice(String), Fs(FsError), Unmapped(u64), Fragmented(usize), Mismatch, Store }
pub async fn prepare(path: &str, image_len: u64) -> Result<ImageFile, ImageFileError>;
impl ImageFile { pub device: String; pub locator: Locator; pub fn resume_offset(&self) -> u64;
                 pub fn store(&self) -> ExtentStore<BlockStore>; }
```

This is Linux's swap-file hibernation, using a file of its own.

`prepare` runs before the freeze:
- it creates the file 0600 and root's, or gives an existing one that owner
  and takes every bit of the others from it; a filesystem that cannot
  refuses the file;
- it grows the file: `fallocate`, or zeros on a block-mapped ext2;
- it maps every 4 KiB block with `bmap` (FIBMAP);
- it finds the device: the mount's source when it names one, or else the
  one registered device holding what the filesystem wrote.

It writes the locator, the file's first block, through the filesystem,
then reads it back raw at the mapped block. It checks a marker in the last
block the same way. A disagreement refuses the file (`Mismatch`) before
any raw write.

The sealed image then goes raw through `ExtentStore` to the blocks after
the locator. More than 169 extents refuses the file; Linux chains swap-map
pages instead. The resume finds the locator through `narf.resume=<device>
narf.resume_offset=<block>` (4 KiB units), Linux's `resume=` and
`resume_offset=`.

#### 3.6.0f Hibernation and resume

```rust
// narf_power::hibernate
pub const DEFAULT_IMAGE_PATH: &str = "/hibernate.img";      // narf.hibernate_file= overrides
pub fn policy() -> PolicyLevel;                              // narf.hibernate_policy=off, else Tpm
pub fn available() -> bool;                                  // hibernation_available: arch restore + (TPM or off)
pub enum HibernateError { AuthorityRevoked, Busy, SecondaryCpus(u32), NoCpuHotplug, NoTpm, ImageFile(..), Freeze(..),
                          Devices, Snapshot(..), Arch(..), Seal(..) }
pub async fn hibernate(cap: &Cap<Power, Invoke>) -> Result<(), HibernateError>;  // hibernate()
pub enum ResumeSkip { NotConfigured, SecondaryCpus(u32), NoDevice(String), NoImage, Refused(..),
                      Payload(..), MemoryMapChanged, OffPolicyRefused, Stale, Arch(..), Devices, Store }
pub fn software_resume() -> ResumeSkip;                      // a Stage::Late initcall
// narf_power::hibernate::arch
pub const SUPPORTED: bool;                                   // x86_64 and aarch64
pub struct ArchRecord { pub entry: u64, pub page_table: u64 }  // in PayloadHeader::arch
pub unsafe fn capture<R>(snapshot: impl FnOnce(ArchRecord) -> R) -> Result<Captured<R>, ArchError>;
pub unsafe fn restore(record, ram, first_pb_phys, safe: &mut dyn SafeFrames) -> Result<Infallible, ArchError>;
// narf_power::hibernate::restore
pub struct Loader;                                           // stages pages in frames the image does not use
pub fn load_payload(verified: &VerifiedResume, store: &dyn ImageStore) -> Result<(PayloadHeader, Loader), RestoreError>;
// narf_arch::x86_64::s4_restore
pub fn copy_loop() -> &'static [u8];                         // core_restore_code, position-independent
pub unsafe fn jump(temp_cr3, loop_phys, first_pb_phys, entry_virt, image_pml4_phys) -> !;
```

`hibernate`, run by the power service for a `disk` write to
`/sys/power/state`, follows Linux's `hibernate()`:
1. Prepare the image file (§3.6.0e), sized from the frames in use, and zero
   the header of an image it may still hold.
2. `freeze_processes`; the async system-PM prepare for S4;
   `freeze_kernel_threads`.
3. `snapshot::preallocate`; `freeze_all_devices`.
4. With interrupts off, `arch::capture` takes the snapshot.
5. `thaw_all_devices` (amdgpu stays frozen); seal the payload under a
   fresh epoch whose only slot the TPM wraps. The TPM's NV counter is
   incremented and gives the epoch its number; 1 is skipped, the number of
   every image sealed before the counter was asked.
6. `poweroff_all_devices`; `hibernation_power_down`.

A failure up to the snapshot thaws, recovering (`PMSG_RECOVER`: the
devices whose freeze succeeded resume), and returns the error. A failed
image write is Linux `hibernate()`'s `swsusp_write` error: no device
callback runs, so the devices stay as the step 5 thaw left them, and what
was written is consumed as below. A failed
`poweroff_all_devices` restores the devices that powered off
(`hibernation_platform_enter`'s `dpm_resume_end(PMSG_RESTORE)`); a Busy
device then rolls the hibernation back with the image consumed
(`power_down`'s `swsusp_unmark`), any other failure powers off as
`HIBERNATION_SHUTDOWN`. The restored image returns from step 4 with
`Captured::Restored`. It frees its copy frames, runs `restore_all_devices`,
consumes the image, thaws and returns `Ok(())`.

Every way out of `hibernate` consumes the image once the asynchronous hooks have
resumed and before the tasks thaw (`discard_image`): only then is a disk on a USB
bus within reach again. The disk of a controller that lost its registers is a new
one after the reset, so for up to 10 s the image file is also looked for by its
locator on every registered device. Before the suspend of the `suspend` mode, as
before any other sleep, the preparation of the drivers ends with a wait for AML
evaluations (`freezer::wait_for_aml`); one that does not end powers the machine
down instead.

`software_resume` is Linux's `software_resume`: a late initcall, reading
through the normal block and TPM drivers. It follows `narf.resume=<device>
narf.resume_offset=<block>` to the locator and runs `attempt_resume`, the
whole-image verification under the recorded TPM policy. A sealed image
whose epoch is not the TPM counter's value, or is 1, is refused (`Stale`):
the keys derive from the epoch, so an image sealed earlier cannot claim a later one.
A counter that does not answer refuses it too. Then:
1. The image is consumed (`swsusp_unmark`; Linux's `swsusp_check` resets the
   signature here too), whether it was refused above or not: the TPM's
   counter is incremented and the image header is zeroed, so no copy of the
   image restores again and a boot that goes on without it, or dies in the
   restore, cold-boots next time. An accepted image whose consumption fails
   is refused. An unsealed image this boot opted in to leaves the counter
   alone.
2. `load_payload` streams the pages into frames no image page uses,
   listing (copy, original) pairs (`restore_pblist`).
3. A RAM-layout hash other than this boot's refuses the image.
4. Devices are quiesced (`freeze_all_devices`).
5. With interrupts off, `arch::restore`.

Any refusal boots on normally.

x86_64's restore reuses S3's saved context and wake trampoline. It builds a
temporary page table that identity-maps every 2 MiB block holding RAM,
executable, and keeps the live kernel half. It copies `copy_loop` into a
safe frame and jumps there. The loop copies the pages with no stack,
installs the image's kernel half (PML4 slots 256..512, now restored) in the
temporary table, flushes the TLB including globals, and enters the image's
`s3_wake_entry` at its *virtual* address, as Linux enters
`restore_registers`. The wake entry reads the saved context through its
virtual address (`set_resume_context_virt`), reloads the image's EFER, CR3,
FS/GS bases, RSP, GDT, IDT, CR0 and CR4, and long-jumps back into
`capture`. Nothing depends on the image's page table identity-mapping its
text. The S3
wake hook brings back only the LAPIC and the CPU while `restoring_image()`.
The wake
continuation writes the image's saved speculation-control MSRs back first,
as for S3: the CPU arrives holding the boot kernel's `IA32_SPEC_CTRL`,
including the SSBD bit of whichever task that kernel was running.

`narf.hibernate_policy=off` seals under the OFF policy instead of a TPM
slot. The key of that image is public: like a default Linux image, it can
be read and replaced by whoever has the disk, and the boot prints
`OFF_POLICY_WARNING`. A resume refuses an OFF image (`OffPolicyRefused`)
unless its own command line opts in too, so an unsealed image someone
planted is never restored.

Both entry points run on the boot CPU (`NotBootCpu` otherwise), because
the restore resumes the saved context there. The power service pins its
hibernation task to CPU 0.

After the devices freeze, no task begins a firmware method any more and those
that run end (`narf_aml::sync::stop_evaluations`; `FirmwareBusy` if one does not
within `pm_freeze_timeout`). Then each secondary CPU is parked between polls with
its queue intact and stopped (`cpu_lifecycle::cpu_park`, `stop_parked`,
scheduler §3.5.1). If one of them cannot be stopped, as an aarch64 CPU of a spin
table, or one that never came online may still run in the kernel
(`cpu_lifecycle::cpus_are_stuck`), there is no hibernation (`NoCpuHotplug`, Linux
`cpus_are_stuck_in_kernel`).
The image is written on the boot CPU alone. The restored image restarts the CPUs
before its devices' restore callbacks; a failure restarts them before thawing. The
resume stops the boot kernel's own secondary CPUs before the jump, so none of them
runs code the image overwrites.

Every CPU leaves its perf counters before it loses them
(`narf_lib::perf::cpu_down`): the boot CPU in the syscore phase of S3 and around
the capture and the jump of a hibernation, each secondary CPU before it stops.
`cpu_up` puts its events back on counters. The secondary CPUs are unplugged there,
which ends the perf events of those CPUs as Linux's CPU hotplug does. In s2idle
every CPU stays online and perf does nothing (`disable_nonboot_cpus(unplug)`).

#### 3.6.1 Power-off paths vs Linux

Linux line numbers are against the reference tree at `~/git/linux`
(`kernel/reboot.c`, `fs/sync.c`, `drivers/acpi/button.c`,
`drivers/base/core.c`, `drivers/nvme/host/pci.c`, `kernel/panic.c`).

| Path | Linux | NARF |
|---|---|---|
| `reboot(2)` RESTART / RESTART2 | `SYSCALL_DEFINE4(reboot)` reboot.c:728 → `kernel_restart` :287 → `kernel_restart_prepare` :100 (reboot notifiers, `usermodehelper_disable`, `device_shutdown` core.c:4805) → `syscore_shutdown` → `machine_restart`. No sync (comment at :726). | `sys_reboot` `userspace/src/handlers/sys_reboot.rs:94,105` → `system::reboot` `power/src/system.rs:149` → `begin_transition` :106 → `before_transition` :83 (log flush, device hooks) → `reboot::restart` (`migrate_to_reboot_cpu`, then the `reboot_type` chain; EFI + PSCI on aarch64). No sync. |
| `reboot(2)` POWER_OFF / HALT | reboot.c:778,782 → `kernel_halt` :315 / `kernel_power_off` :705 → `kernel_shutdown_prepare` :302 → `do_kernel_power_off_prepare` → `migrate_to_reboot_cpu` → `syscore_shutdown` → `machine_power_off`. No sync. | `sys_reboot` :121 → `system::power_off` `system.rs:182` → `before_transition` → ACPI S5 (PSCI SYSTEM_OFF). HALT powers off too (LINUX-GAP: no halted-but-powered state). No sync. |
| Power button, consumer open | `acpi_button_notify` button.c:440: `KEY_POWER` 1/0 + SYN (:466–469), netlink event (:471); logind's `HandlePowerKey=` decides. | `button::report_press_on` `power/src/button.rs:83`: `KEY_POWER` 1/0 + SYN to the readers; nothing else. |
| Power button, no consumer | Nothing — powering off is userspace's job. | NARF extension: `orderly_poweroff(PowerButton, false)` → worker → `run_cmd(poweroff_cmd)` (what logind would start); helper failure → nothing more. No kernel sync, no device shutdown. |
| `orderly_poweroff(force)` | reboot.c:914 → `poweroff_work_func` :900 → `__orderly_poweroff` :877: `run_cmd(poweroff_cmd)` :842 (`call_usermodehelper(.., UMH_WAIT_EXEC)`, env `HOME=/`, `PATH=/sbin:/bin:/usr/sbin:/usr/bin`); on failure and `force`: `emergency_sync()` + `kernel_power_off()`. | `orderly::orderly_poweroff` `power/src/orderly.rs:120` → worker `start_worker` :209 → `orderly_poweroff_work` :316: `run_cmd` :274 → `umh::call_usermodehelper_exec` `userspace/src/umh.rs:80`; on failure and `force`: `emergency_sync` :429, then `system::power_off`. |
| `emergency_sync()` | fs/sync.c:134 queues `do_sync_work` :115 (inodes, `sync_fs` nowait, bdevs, then again with wait) and returns; `kernel_power_off` runs concurrently with it. | Awaited, bounded 60 s: mapped pages, `sync_all` (every superblock's `syncfs`, then a flush per written disk), then the power-off. **Stronger than Linux**: the sync finishes before any device shutdown hook runs. |
| Running user tasks on the forced path | Neither `emergency_sync` nor `kernel_power_off` freezes or kills tasks; `device_shutdown` → `nvme_shutdown` pci.c:3868 → `nvme_dev_disable(shutdown=true)` :3291 freezes the queues (:3301) and waits `NVME_IO_TIMEOUT` for in-flight I/O (:3307) before CC.SHN; a later submitter blocks in `blk_queue_enter`. | Same: no freeze or kill. `nvme::shutdown_all_controllers` `drivers/nvme/src/imp.rs:6134` refuses new requests and waits up to 30 s for in-flight I/O before Flush + CC.SHN. LINUX-GAP: a request submitted after the shutdown started fails (`slot_of` :4772 returns `None`) instead of blocking on a frozen queue. |
| Hardware protection | `__hw_protection_trigger` reboot.c:1028: once (`allow_proceed`), `hw_failure_emergency_schedule(ms_until_forced)`, `orderly_poweroff(true)`; `hw_failure_emergency_action_func` :962 → `kernel_power_off()` (no sync) → `emergency_restart()`. | `orderly::hw_protection_shutdown` :517: once, arms the watchdog `hw_failure_emergency_watchdog` :484 (`power_off()`, no sync, after `ms_until_forced`), `orderly_poweroff(HwProtection, true)`. LINUX-GAP: no `hw_protection=reboot` action, no `emergency_restart` after a failed forced power-off. |
| Kernel power-off asked from IRQ | n/a (`kernel_power_off` sleeps; never called from IRQ). | `begin_transition` refuses, requests `IrqContextRequest`; the worker runs `power_off()` (no helper, no sync). |
| Panic | `panic()` panic.c:718–742: `panic_timeout` > 0 → `emergency_restart()` after the delay; 0 (default) → spin forever. | `console::panicking` takes the same steps (`console/` §3.2): `panic=N` restarts through `reboot::emergency_restart`, 0 (default) halts. |
| SysRq o / b / s / u, Ctrl-Alt-Del | `sysrq_handle_poweroff` → `do_poweroff` power/poweroff.c:19 (`kernel_power_off`); `emergency_restart`; `emergency_sync`; `emergency_remount`; `ctrl_alt_del` reboot.c:828 (C_A_D → `kernel_restart`, else SIGINT to pid 1). | LINUX-GAP: only SysRq-T is implemented (`sysrq_pump` `userspace/src/handlers/core.inc.rs:15623`). Ctrl-Alt-Del on a virtual terminal is as on Linux (`userspace/src/handlers/sys_reboot.rs::ctrl_alt_del`; `kernel.ctrl-alt-del`, `kernel.cad_pid`). |

**Why two quiesce variants.** A driver that has only a single
`quiesce` method must conservatively assume power loss, which means
running the full save sequence on every retention-class suspend —
expensive and pointless. The split lets the framework call the cheap
path for S1 and the expensive path only when needed, and makes the
power-loss assumption explicit at the ABI rather than hiding in
driver implementation.

### 3.7 Power service (event → policy → action)

```rust
// service: the actor between platform power events and §3.3's core
pub enum PowerAction { Suspend, Freeze, PowerOff }
pub enum ButtonAction { Ignore, Suspend, PowerOff }
pub struct PowerPolicy {
    pub suspend_on_lid_close: bool,          // default true
    pub sleep_button: ButtonAction,          // default Suspend
    pub power_button: ButtonAction,          // default Ignore (§3.6 owns the key)
    pub warn_on_critical_battery: bool,      // default true
}
pub fn set_policy(cap: &Cap<Power, Grant>, p: PowerPolicy) -> Result<(), PowerError>;
pub fn policy() -> PowerPolicy;

pub trait ActionExecutor: Send + Sync { fn execute(&self, action: PowerAction); }
pub fn install_action_executor(cap: &Cap<Power, Grant>, e: Arc<dyn ActionExecutor>) -> Result<(), PowerError>;
pub fn install_warning_hook(cap: &Cap<Power, Grant>, h: Arc<dyn Fn() + Send + Sync>) -> Result<(), PowerError>;

pub fn on_lid_changed(closed: bool);         // IRQ-safe intake
pub fn on_ac_changed(state: AcAdapterState);
pub fn on_power_button_press();
pub fn on_sleep_button_press();
pub fn request_action(action: PowerAction);  // policy-free direct request

pub struct StateProviders { /* ac_adapter, lid, battery, cpu/gpu temp closures */ }
pub fn register_state_providers(cap: &Cap<Power, Grant>, p: StateProviders) -> Result<(), PowerError>;
pub fn snapshot() -> LaptopStateSnapshot;
pub fn start_worker();                       // Stage::Late initcall
```

The service holds no `Cap`: configuration is cap-gated, execution is
delegated to the installed `ActionExecutor`, whose owner holds the
authority (the platform composition mints the suspend
`Cap<Power, Invoke>` at its call site). Intake only records the
request as a bit in an atomic mask and wakes the worker — duplicate
requests coalesce, and no action ever runs in the notifying (IRQ /
SCI subscriber) context. The worker (or any task-context caller of
`pump_pending`) executes pending actions in Suspend → Freeze →
PowerOff order — the sleeps run first, and a power-off queued
alongside them is served on the next pump, after resume. With no
executor installed, requests stay pending rather than being
dropped; installing an executor wakes the worker.

Userspace sleep requests (§3.3) enter through the same queue: the
platform composition root (`drivers/platform` power-service
wiring, Stage::Late) installs the `sleep_request` hook, which maps
`SleepState::Freeze` → `PowerAction::Freeze` and
`SleepState::Mem` → `PowerAction::Suspend` via `request_action`.
The executor's `Freeze` arm mints a `Cap<Power, Invoke>` and calls
`s2idle::suspend_to_idle`, parallel to the `Suspend` arm's
`s3_enter` — the two sleep states are distinct actions because
they run distinct cores, and neither may silently stand in for
the other.

`snapshot()` fuses the registered `StateProviders` (closures that
may evaluate AML — never invoked under the service lock), falls
back to event-cached AC / lid state, drains the button-press
counters into the snapshot exactly once, and edge-triggers the
warning hook on a transition into `LaptopStateSnapshot::
is_running_low_on_battery()` when policy enables it.

Linux has no in-kernel low-battery warning: it exposes
`capacity`, `capacity_level`, `alarm` and change uevents, and
UPower's `up_daemon_compute_warning_level()` decides. NARF keeps a
warning hook for its console, but its trigger follows UPower's
default policy (`LaptopStateSnapshot::battery_warning_level()`):
no warning unless the composite battery (all batteries folded
together, charging if any charges) is discharging and the AC
adapter is known to be offline — an unknown AC read is not "on
battery" — then Low at or below 20%, Critical at or below 5% and
Action at or below 2% of last-full capacity. A battery whose
capacity is unknown counts as 5% when `_BST` sets CRITICAL, as
UPower's `capacity_level` fallback does; otherwise the `_BST`
CRITICAL bit (the firmware's `design_capacity_low`) plays no part.
The hook fires once on reaching Critical and re-arms only when a
snapshot shows AC online, the battery above 20%, or the battery
gone, so a battery hovering at the threshold or a flapping state
bit does not re-fire it. The hook only logs: the kernel takes no
action at UPower's Action level, which stays userspace policy. The
§3.3
production-S3 arm/validated gates are unchanged: the service
requests suspend, the core still decides.

Each discovered SBS pack also exposes a read-only
`/sys/class/power_supply/SBS<slot>/` interface (Refs #2747).
The serial is four lowercase hex digits; manufacture year/month/day are
decimal. Live properties report temperature in tenths of a degree Celsius,
time-to-empty (now/average) and average time-to-full in seconds, signed
average current and charge-current limit in µA, charge-voltage limit in µV,
and capacity error margin in percent. Like Linux's SBS sysfs ABI, the time
attributes convert the entire unsigned word (including 0xffff); this does
not change the internal snapshot's unavailable-time convention. Optional
registers are read on demand: a failed read returns EIO for that attribute
and omits the corresponding uevent field, without rejecting the pack.
Both capacity unit families are exposed, as Linux's SBS driver does:
`charge_now`, `charge_full` and `charge_full_design` in µAh, and
`energy_now`, `energy_full` and `energy_full_design` in µWh, read from the
same registers (RemainingCapacity, FullChargeCapacity, DesignCapacity).
Every live capacity read, these and the snapshot's remaining capacity,
forces `BatteryMode.CAPACITY_MODE` to the family it reports, waits 1 ms
after a switch, reads, and restores the pack's own mode, under the SBS
subsystem lock; the mode is restored even when the read fails. The
snapshot keeps the family the pack used at enumeration, so a later
firmware flip of the mode never changes its units or scaling.

The temperature providers are registered by the hwmon crate,
not the platform composition: `narf-drivers-hwmon`'s
`hwmon-power-providers` initcall (Stage::Late) fills
`StateProviders.cpu_temp_mc` with a live read of the hwmon
registry — k10temp `Tdie` preferred, coretemp `Tpackage` as the
fallback, `None` when neither driver has probed (the field
stays unknown, never a fabricated zero). The dependency cannot
run the other way (hwmon already depends on platform), and the
merge semantics of `register_state_providers` make the order
between the two compositions immaterial. `gpu_temp_mc` is
registered by `narf-drivers-gpu` (`amdgpu-power-providers`,
Stage::Late). It never queries the SMU: Linux polls no GPU
sensors, so the provider reports the edge temperature of the
last sensor read some reader made (hwmon, sysfs,
`AMDGPU_INFO_SENSOR`, debugfs) while that reading is no older
than one `monitor::POLL_INTERVAL_MS`, and `None` otherwise —
unknown, never a stale or fabricated value. A system on which
nothing reads GPU sensors therefore has no `gpu_temp_mc`. Navi31's SMU throttling-interrupt counter is likewise not live counting: it will count (`amdgpu_navi31_thermal::Status::throttling`) once the platform run loop lands and drives `Monitor::handle`, but today no production caller of it exists and the counter stays zero — wired code awaiting its activator. Throttler start/stop transitions are not logged: Linux logs nothing on throttle interrupts for Navi22/31/48 and never logs a stop anywhere, so the gap stands as Linux parity — no transition logging and no periodic diffing.

On ACPI SBS systems, the kernel boot option `sbs.disable_charger_broadcasts=1`
requests that each discovered pack stop broadcasting charging current and
voltage to the charger (BatteryMode bit 14). Use it only on platforms that
manage charging without those broadcasts. By default the firmware setting
is untouched; `=0` does not force broadcasts back on. A configuration
error is logged for that slot and does not hide an otherwise readable pack.

The platform battery provider behind `StateProviders.battery`
returns a list of readable packs from one inventory. Its first entry
supplies the primary info and state; subsequent entries populate
`extra_batteries` and are folded into the composite battery the
critical-low warning reads.
The composition root (`drivers/platform` power-service wiring)
checks each ACPI control-method battery (`PNP0C0A`) for presence,
preferring `BAT0` and otherwise ordering by full namespace path.
A missing or unreadable pack does not hide any other pack, and a
failed read is not grounds to switch transports. Each present pack
is evaluated through the shared info
path (`narf_power::battery::BatteryDevice::info`: `_BIX` first,
`_BIF` fallback, `_BST` for live state) — the same path the
sysfs bridge reads, so the snapshot and sysfs cannot disagree
about which method supplies the info (Refs #2725); on
machines whose battery subsystem is an ACPI Smart Battery
Subsystem (`ACPI0002`, ACPI §10.1) — which has no control-method
battery at all — it falls back to the SBS driver
(`drivers/platform` `sbs`), which speaks the Smart Battery Data
Specification command set over the SMBus host (battery at 0x0B,
selector / system manager at 0x0A, charger at 0x09) and maps the
result into the same `(BatteryInfo, BatteryState)` pair,
including the `CAPACITY_MODE` 10 mW scaling and the selector
routing for multi-battery subsystems. Consumers of `snapshot()`
see one battery abstraction regardless of which transport
produced it. An SBS battery that does not answer (NAK) or whose
answer cannot be decoded or attributed (an out-of-range SMBus block
length, a selector routed to the wrong pack) is reported absent by
the provider — never published with fabricated values. As in
Linux's SBS driver, values a pack does return are published as read:
zero capacities, temperature or voltage and a nonzero `BatteryStatus`
error code do not hide it, a relative state of charge above 100 % is
clamped to 100, and identity strings trust the SMBus block count.

SBS snapshots and the per-slot charging query use the same charge state.
A pack flagged fully charged is Full only at zero current; while current
flows its sign determines direction. Other packs are idle at zero and
otherwise follow the discharging flag. A change of effective charge
state during polling notifies listeners even if the status word is unchanged.
The optional `PowerSource::capacity_level() -> Option<BatteryCapacityLevel>`
query returns `None` for unsupported sources or failed reads. An SBS pack
returns Unknown until initialized, then Full if flagged fully charged,
Critical if fully discharged or asserting its remaining-capacity alarm,
Low when measured capacity is at or below a nonzero alarm threshold, and
Normal otherwise. Capacity level does not change with current direction.
The SBS service snapshot sets the critical status bit only for a
fully discharged pack: neither crossing the numerical threshold nor an
alarm notification alone trips the service's critical-warning policy.

#### 3.7.1 Power monitor — the periodic watcher (Refs #750)

```rust
// monitor: the periodic watcher; re-enables the bisect-disabled
// `power-monitor` initcall (the stub evaluated live AML on the boot
// path and could hang the bring-up laptop).
pub const POLL_INTERVAL_MS: u64 = 5_000;
pub fn poll_once() -> LaptopStateSnapshot;
pub fn latest() -> Option<LaptopStateSnapshot>;
pub fn poll_count() -> u64;
pub fn start_watcher();                 // Stage::Late initcall
```

On SBS machines with discovered packs, an AC notification (including
unknown direction) schedules a poll of every pack one second after the
most recent notification. Repeated notifications share one pending task.
The callback does no SMBus I/O. The delayed poll uses the ordinary
status and low-capacity change notifications; it does not add a permanent
one-second timer or replace the monitor's five-second fallback.

The `power-monitor` initcall only spawns the watcher task; every
poll runs from task context via `service::snapshot()`, so no AML
method is ever evaluated on the boot path and a slow or hung EC
method can wedge at most the watcher task — never boot, and never
the service worker (a separate task). Each poll produces a fused
snapshot (which is what fires the edge-triggered critical-battery
warning hook — the watcher is the first production caller of
`snapshot()`), diffs the AC and lid fields against the previous
poll, and feeds genuine transitions into the service intake
(`on_ac_changed` / `on_lid_changed`), so a transition the EC /
AML-Notify event path missed still reaches policy. The feed is
edge-triggered: a lid that stays closed across polls requests
suspend exactly once. The first poll only seeds the baseline and
feeds nothing — the event path owns the initial state, so a lid
already closed at watcher start (e.g. a docked laptop) never
suspends the machine on a poll. The latest snapshot is cached for
`latest()` so diagnostics and the UI can read the last polled state
without re-evaluating AML; the watcher owns the button-counter
drain cadence.

#### 3.7.2 SBS charger telemetry

The ACPI SBS driver exposes a responding SBS charger as the read-only
`/sys/class/power_supply/sbs-charger` mains supply independently of any
battery pack. `sbs_revision` and `sbs_selector_support` describe the
capabilities at discovery; `online`, `present` (battery present), `status`,
`sbs_charger_level`, and `sbs_status_word` read the live charger status.
Reserved levels/revisions are reported as `unknown`; unreadable live
properties return an I/O error, not zero. Reading these files does not
program the charger or select a battery.

#### 3.7.3 SBS manager mains supply

When a System Manager or standalone selector answers at 0x0A, the ACPI SBS
driver also publishes Linux sbs-manager's mains supply as
`/sys/class/power_supply/sbsm-0-000a` and as an `AcAdaptor` power source.
`online` is `BatterySystemStateCont()` bit 0 (AC_PRESENT); `charge_type` is
`N/A` when no `BatterySystemState()` CHARGE bit (4–7) is set, otherwise
`Trickle`, or `Fast` when `sbs.ltc1760=1` declares an LTC1760 and its
register 0x3c turbo bit (7) is set. Each read is live; a failed read returns
an I/O error and is omitted from `uevent`, never reported as off-line.

`max77759` is the panther MAX77759 gauge/charger/Type-C model (#5686):
read-only fuel-gauge, charger-status and TCPCI role readout over a bus
seam (TOP `0x66`, charger `0x69`, gauge `0x36`, TCPC `0x25`), with
charger control present only behind `ChargeGate` — evidence legs
(silicon validation, trusted battery model) default off, and a charge
plan additionally requires a trusted gauge, SOC below the 80% desk
limit, battery temperature inside the guard band, valid input and a
healthy battery detail. Stopping the charger is never gated. No
battery model is loaded and no shunt value is guessed; both are named
remainders until silicon/board data lands.

## 4. Invariants & safety properties

- Suspend never returns without either `WokeUp` or `Aborted`;
  wedging is impossible (caller owns the timeout).
- C-state exit latency accounting is honest — we never enter a
  state whose worst-case exit would miss the next timer deadline.
- Thermal emergency shutdown is idempotent and signal-safe.
- The kernel never syncs filesystems or shuts block devices down on its own
  initiative while it lets user tasks run, except on the forced fallback of
  an orderly power-off whose userspace command could not be started (and the
  hardware-protection watchdog): there, as in Linux, tasks are not frozen;
  the emergency sync completes (bounded) before any device shutdown hook
  runs, and the block driver drains in-flight I/O before it shuts the device
  down. `reboot(2)` and the orderly power-off never sync on userspace's
  behalf.
- A sync report counts a filesystem whose `syncfs` failed as failed, never
  as synced.
- DVFS changes are bounded: no transition takes longer than its
  declared `transition_latency`.
- Per-CPU HWP/CPPC registers are enabled, read, and written only while
  executing on their owning CPU. A BSP loop must never impersonate remote
  CPUs; remote updates require a pinned worker or CPU rendezvous.
- Firmware capability tuples must satisfy
  `lowest <= nominal <= highest` and `highest != 0` before any request is
  programmed. Invalid tuples disable the backend on that CPU.
- Monotonic time never goes backwards across suspend/resume.
  Wall time jumps forward by the measured suspend duration.
- Per-driver `suspend` must be callable from the runtime or
  system-wide paths; must tolerate concurrent invocation being
  serialised by `power/`.
- Runtime PM never holds its state lock across an await, and a device
  callback's failure, cancellation or refusal leaves the status consistent:
  a refused suspend is `Active`, a failed resume `Suspended`, a cancelled
  transition carries a sticky error until the driver re-establishes the
  state. A parent is never runtime-suspended while a child that does not
  have it ignore children is active.
- A `DevicePmOps` system-sleep suspend callback that fails leaves its
  device as its Linux driver leaves it: the fan-out stops at it and never
  resumes it (`dpm_suspend` / `device_resume`'s `power.is_suspended`); only
  its `complete` follows. A registration standing for several devices
  resumes the ones it already suspended before failing.
- An `AsyncSystemPm` implementation must never retain an IRQ-safe lock across
  an await. Every hook whose prepare completed receives exactly one paired
  resume attempt, including when a later prepare or the synchronous fan-out
  aborts the transition.

## 5. Architecture notes

### x86_64
- **C-states:** MWAIT + CPUID leaf 5 for supported states; newer
  CPUs expose via ACPI `_CST` objects. Default: MWAIT-based.
- **P-states:** Intel HWP (Hardware P-States) preferred; fallback
  to ACPI `_PSS`. AMD CPPC analogous.
- **Suspend:** ACPI S3 via `FADT`'s `PM1a_CNT` block; S4 via
  `hibernate` image written to a pre-configured partition. Past the
  production / test S3 gate (and only there), the entry finishes Linux's
  `acpi_sleep_prepare(S3)` (`acpi_enable_wakeup_devices(S3)`,
  `\_SST(3)`) and sleeps through `acpi_hw_legacy_sleep` (all GPEs off, only
  the wake GPEs on, SLP_TYP then SLP_EN); the wake path, or a sleep that did
  not happen, runs `acpi_leave_sleep_state_prep` (SLP_TYP back to `\_S0_`,
  `s0_slp_typ()`) and `acpi_pm_finish`'s `acpi_disable_wakeup_devices(S3)` +
  `acpi_leave_sleep_state(S3)` (`\_SST(2)`, GPEs off then the runtime set,
  `\_WAK(3)`, WAK_STS cleared, power / sleep button events enabled,
  `\_SST(1)`), before the devices resume (Linux runs `acpi_pm_finish` after
  the noirq resume phase). Unarmed S3 is unchanged.
- **Thermal:** MSR-based package temperature + ACPI thermal zones.

### aarch64
- **C-states / idle:** WFI for shallow; PSCI `CPU_SUSPEND` with
  implementation-defined state IDs for deeper.
- **P-states:** platform-specific; often CPPC via PCC mailbox on
  SystemReady boards.
- **Suspend:** PSCI `SYSTEM_SUSPEND`; `SYSTEM_OFF` / `SYSTEM_RESET`
  for shutdown/reboot.
- **Thermal:** platform-defined; often via PCC or an SCMI
  coprocessor.

## 6. Dependencies

- **Consumes:** `arch/` (C-state / P-state primitives, PSCI),
  `scheduler/` (freeze tasks, CPU hot-plug), `time/` (clock fast-
  forward), `drivers/` (iterate + quiesce), `capabilities/`,
  `interrupts/` (disable / re-enable around suspend),
  `tracing/` (power events), `frame/` (emergency shutdown).
- **Provides to:** `scheduler/` (EnergyAware governor reads + hints),
  `drivers/` (runtime PM harness), `userspace/` (suspend cap for
  a session manager in Stage 4).

## 7. Stage assignment

| Stage | Lands                                                        |
| ----- | ------------------------------------------------------------ |
| 2     | C-state registration + simple idle governor (WFI / MWAIT C1). |
| 3     | DVFS governor framework, Performance / Powersave governors, per-driver runtime PM trait. |
| 4     | Suspend-to-RAM (S3 / PSCI), thermal zones + throttling, EnergyAware governor coupled to `scheduler/`. |
| post-1.0 | S4 hibernate, deep platform states, battery / AC integration on laptop-class targets. |

## 8. Resolved decisions

### 8.1 Tickless idle (resolved)

**Decision:** **opt-in tickless via `narf.power.tickless=1`
boot param**, off by default. When enabled, an idle CPU
disarms its periodic timer and reprograms only when the
nearest scheduled wake (timer, hrtimer, sleep) requires it.

Cost to `time/`: tickless CPUs produce no per-tick
`timekeeper` snapshot updates; `monotonic_ns()` still works
(reads the per-call TSC + last-tick anchor; staleness bounded
by re-arm latency). Wall-clock readers may see microsecond-
range jitter; acceptable per `time/spec` §8.1.

Default is off for v1.0 — the per-tick scheduler-budget
accounting and tracing-event timestamps are slightly more
predictable with ticks. Datacenter / DPDK-style workloads
can opt in.

### 8.2 E-core / P-core energy model (resolved)

**Decision:** **Linux's energy model and energy aware
scheduling**. `power/` has a table for each performance domain
(`energy_model`, §3.2), and `scheduler/` places the tasks that
wake up by it (`narf_scheduler::energy`). Realtime and deadline
tasks do not go by energy. A platform that says nothing about
power has no model, and its scheduler works as without one.

### 8.3 AML evaluation (current implementation)

The earlier no-AML design decision is superseded by the in-tree
`narf_aml` evaluator and production platform providers. Battery, AC, lid,
thermal and fan drivers evaluate firmware methods. The PCI wake owner also
evaluates exact `_PRW`, `_DSW` and `_PSW` objects under the platform's current
Power grant. Unsupported firmware forms fail closed; the interpreter's
existence does not establish arbitrary power-resource, D3cold or external-GPE
support. Static ACPI tables, Devicetree and SCMI remain independent sources
for the platform paths that use them.

### 8.4 S3 vs modern standby (resolved)

**Decision:** **modern standby (S0ix / connected standby) is
v1.0 default**; legacy S3 is supported as a fallback.

Modern-standby flow:
1. User initiates suspend.
2. NARF freezes user processes.
3. Drivers receive `Driver::quiesce()` → enter D3hot/D3cold
   per their PM hooks.
4. Kernel waits for wake events (network packet, lid open,
   timer alarm) on idle CPUs in deepest C-state.
5. On wake, the inverse — drivers exit D-state, processes
   thaw.

S3 (RAM-only suspend with full CPU power-off) is supported
where the platform offers it; the flow is the same with
deeper sleep.

The driver-side hooks (`Driver::quiesce`, `Driver::resume`,
`DState` transitions) are already in `drivers/spec`; this
spec just wires them to the system-level transition.

### 8.5 SCMI integration (resolved)

**Decision:** **SCMI is a bus-like service under `bus/`**,
not a separate top-level subsystem. SCMI-attached devices
(thermal sensors, DVFS controllers, reset controllers,
voltage regulators) appear as `BusDevice`s with `BusKind::Scmi`
and matched by their SCMI protocol id.

A small `narf-drivers-scmi-transport` driver owns the
shared-memory mailbox to the SCMI server (firmware), and
specific protocol drivers (e.g.
`narf-drivers-scmi-perf` for performance-domain DVFS) bind
to it via `bus/`'s match-table.

This keeps the framework uniform — SCMI is just another bus
— and lets PM features evolve as ordinary driver code.

## 9. ABI versioning

`power/` exports through SDK at `@v0`:

- `DState` enum (D0..D3Cold).
- `Cap<DevicePm, _>`, `Cap<FreqHint, _>`, `Cap<Power, _>`.
- `DeviceRuntimePm::transition(target: DState)`.
- `energy_model::perf_domain(cpu)`.

`POWER_ABI_MAJOR = 1`, `POWER_ABI_MINOR = 0`.

## 10. Open questions

(none — all v0.1 questions resolved in §8)
