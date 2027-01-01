# Watchdog subsystem specification

## 1. Purpose & scope

The watchdog class owns the kernel side of hardware watchdogs:
a device registry (`WatchdogDevice` trait + global registry), its
userspace surface (`/dev/watchdog`, `/dev/watchdog<N>`,
`/sys/class/watchdog`), and the drivers: Intel TCO (iTCO) probed
from the ACPI WDDT, Intel 6300ESB (PCI), the BCM2835 PM
watchdog (devicetree), and the Google GS201 cluster watchdogs
(devicetree, Pixel 7). In scope: timer programming, pet
(keepalive), halt, status, and the iTCO's NO_REBOOT flag. Out of
scope: SMI routing, the PCI TCOBASE probe route, pretimeouts and
their governors, and probing SBSA/SP805 watchdogs (see §8).

## 2. Assumptions

- A driver registers under a name of its own; duplicate names
  replace (backlight-registry idempotency) and keep the node.
- The WDDT Address field is the TCO register-block base in I/O
  space (WDDT 1.0). A base outside the 16-bit I/O-port space
  fails probe rather than being truncated.
- The TCO timer ticks at ~0.6s (EDC TTMR description); the
  driver never assumes a WDDT `period_us` unit (unpinned).
- `probe_from_info` performs no register writes. `probe_from_wddt`
  then clears NO_REBOOT, to see that it can be cleared, and halts the
  timer, as `iTCO_wdt_probe` does, before the device is registered.
  Arming is an explicit `set_timeout` action.
- The driver never programs registers whose semantics are not
  pinned to a citable source (TCO_DAT_IN/OUT, the TCO message
  registers).

## 3. Public interface

- `trait WatchdogDevice: Send + Sync + Debug` — `name()`,
  `set_timeout(secs) -> Result<(), WatchdogError>`, `pet()`,
  `stop()`, `status() -> WatchdogStatus`, `info() ->
  WatchdogInfo` (read once at registration), `lock()` (make a
  running timer unstoppable in hardware, where possible) and
  `resume()` (program again what a system sleep lost).
- `WatchdogInfo { identity, min_timeout, max_timeout, timeout,
  bootstatus, timeleft }`; `WatchdogInfo::new(identity)` has a 30 s
  timeout and claims nothing else.
- `register_watchdog(Arc<dyn WatchdogDevice>)`, the device in shared
  memory (`narf_lib::sync::shared_arc`),
  `unregister_watchdog(name)`, `watchdog_devices()`,
  `watchdog_device(name)`.
- `i6300esb::register_pci_driver()`: 8086:25ab, name
  `"i6300esb"`; `itco` registers as `"iTCO_wdt"`, `bcm2835` as
  `"bcm2835-wdt"`.
- `WatchdogStatus { armed, timed_out, second_timeout,
  timeleft_secs, no_reboot_control }`; `WatchdogError {
  InvalidTimeout, NoReset, NotPresent, ClockRateUnknown }`;
  `NoReset`: hardware or firmware keeps an expiry from resetting
  the machine; `ClockRateUnknown`: timeout programming refused
  for want of an explicit source-clock rate (GS201, #5677).
- `gs201` — `google,gs201-cl0/cl1-wdt` (panther: reg
  `0x10060000`/`0x10070000`, INTID 797/798, `timeout-sec = <30>`,
  PMU syscon `0x18060000` via `samsung,syscon-phandle`, cluster
  index cross-checked against the compatible), registered as
  `"gs201-wdt-cl0"`/`"gs201-wdt-cl1"`. `parse_node` decodes the
  node; `ArmedState::{Disarmed, ArmedReset, ArmedInterrupt,
  ArmedResetAndInterrupt, EnabledNoOutput}` is decoded from
  WTCON alone; `snapshot()` is the read-only probe (WTCON/WTDAT/
  WTCNT, never WTCLRINT). `try_pet()` reloads WTCNT and refuses
  disarmed/zero-reload; `handle_irq()` pets then writes
  WTCLRINT. `disable()` refuses under production policy and
  needs `with_disable_opt_in()`; `program_timeout(secs)` needs
  an explicit clock rate (`with_clock_hz`, #5677) and follows
  Linux `s3c2410wdt_set_heartbeat` + start arithmetic
  (`plan_timeout`, 16-bit counter). PMU mask/counter-enable/
  reset-status bits are the gs101 variant's, labelled inference
  (`GS101_PMU_INFERENCE`, `pmu_enable_plan`) and written only
  under `with_pmu_inference(backend)`; production probe does
  not claim the PMU syscon, binds the DT IRQ no-autoen
  (unmasked only when ENABLE+INTEN), resolves/prepares the DT
  `watchdog`/`watchdog_src` clocks through `narf_clk` (only
  `watchdog_src` may supply the timeout rate; unresolved or
  bus-only clocks leave it unknown), and reports
  `no_reboot_control = true`.
- `itco::PortIo` trait (`read_u8/write_u8/read_u16/write_u16`
  over I/O ports); `RealPortIo` (x86_64, via
  `narf_arch::x86_64::io_port`).
- `itco::ItcoWatchdog<P: PortIo>` — `probe_from_info(WddtInfo,
  P, NoReboot) -> Option<Arc<Self>>`, `probe_from_wddt()` (x86_64,
  boot-parsed WDDT; claims the 32 ports of the block), `allow_reset(bool) -> bool`, `base()`,
  `tick_range()`.
- `itco::NoReboot { Control, Gcs(MmioRegion) }` — where the chipset
  keeps the flag: TCO1_CNT bit 0 (TCO version 6, Cannon Lake on), or
  GCS bit 5 at RCBA + 0x3410 (version 2, ICH6 to the 9 series). The
  version follows from the LPC bridge's or SMBus function's PCI id.
- `register_initcalls()` — Stage::Device `"watchdog/itco"`
  initcall on x86_64 (no-op elsewhere); `NotPresent` when no
  usable WDDT is present.
- `register_initcalls()` also registers `"watchdog-bcm2835"`,
  `"watchdog-i6300esb"` and `"watchdog-gs201"` at Stage::Subsys.
- Boot wiring (frame, TCB-touch — see the safety argument):
  `parse_wddt` runs best-effort alongside the other ACPI table
  parses, and the enumeration calls
  `narf_drivers_watchdog::register_initcalls()`.

### Userspace surface (`dev`, Linux `watchdog_dev.c`)

Registration takes the lowest free id `N` and publishes
`/dev/watchdog<N>` (135:N, 0600) and `/sys/class/watchdog/watchdog<N>`;
id 0 is also `/dev/watchdog` (misc 10:130).

- Open starts the timer (`EBUSY` while another file is open). Every
  non-empty write reloads it.
- Close stops it only if the last write held a `V` and `nowayout` is
  clear. Otherwise it is reloaded once, a line is logged, and the
  machine resets unless the node is opened and pinged in time.
- ioctls: `WDIOC_{GETSUPPORT, GETSTATUS, GETBOOTSTATUS, SETOPTIONS,
  KEEPALIVE, SETTIMEOUT, GETTIMEOUT, GETTIMELEFT, GETPRETIMEOUT}`.
  `SETTIMEOUT` outside the device's limits is `EINVAL`;
  `GETTIMELEFT` without a counter to read and `SETPRETIMEOUT` are
  `EOPNOTSUPP`.
- sysfs: `identity`, `options`, `fw_version`, `min_timeout`,
  `max_timeout`, `timeout`, `timeleft`, `bootstatus`, `state`,
  `status`, `nowayout` (writable, one way: 1 cannot be cleared).
- A timer that already ran at registration is reloaded by the kernel at
  half its timeout until the node is first opened. The keepalive task runs on
  any CPU as SCHED_FIFO, priority 50, like `watchdogd`.
- Suspend, reboot and power-off stop running timers; resume programs and
  re-arms them.
- After `unregister_watchdog` the nodes are gone and open files get
  `ENODEV`.

### Pinned TCO register map (EDC ID 834819 + Linux iTCO_wdt)

| Register | Offset | Width | Semantics |
|----------|--------|-------|-----------|
| TCO_RLD  | +0x00  | u16   | Read = current count (9:0); any write reloads. |
| TCO1_STS | +0x04  | u16   | RW/1C; bit 3 TIMEOUT (first expiry). |
| TCO2_STS | +0x06  | u8    | Bit 1 SECOND_TO_STS (second expiry). |
| TCO1_CNT | +0x08  | u16   | Bit 11 TMR_HLT (1 = halted). |
| TCO2_CNT | +0x0a  | u16   | Documented, not programmed. |
| TCO_TMR  | +0x12  | u16   | Bits 9:0 reload value; 0/1 ignored; ~0.6s/tick. |

Timeout conversion: `ticks = ceil(secs / 0.6)`, valid on
[2, 1023] intersected with the WDDT count bounds when those
intersect [2, 1023]; otherwise the EDC range. Out-of-range
requests are rejected, never silently clamped.

`set_timeout` write order: clear TIMEOUT → program TMR →
clear halt → write RLD. `pet` order: write RLD → clear
TIMEOUT. `stop` sets halt only.

## 4. Invariants

- `probe_from_info` never writes a register; only `set_timeout`,
  `pet`, `stop` and `allow_reset` write, and only within the probed
  block and GCS.
- An iTCO device is registered, and starts, only with NO_REBOOT read
  back as clear; `stop` sets it again.
- One node has at most one opener, and `nowayout` never goes from
  set to clear. Ioctls, writes, close, suspend and unregister of a
  node are serialised by its state lock, so a device is never
  re-armed after it was unregistered.
- The i6300ESB timer registers are only written inside an unlock
  sequence held together by the driver's lock.
- STS1 writes carry exactly the TIMEOUT bit (RW/1C discipline);
  no blanket status clear can wipe unrelated sticky bits.
- CNT1 writes are read-modify-write, preserving every bit
  except TMR_HLT and, on version 6, NO_REBOOT.
- A requested timeout is never silently replaced by a
  different one: out-of-range requests fail.
- The driver never touches SMI_EN/TCO_EN or the message registers.
- GS201 probe writes no register and never stops a bootloader
  watchdog: an armed timer is registered for class keepalive
  petting, production `stop()`/`disable()` refuse without
  writing, `set_timeout` refuses without an explicit clock rate,
  and the inferred gs101 PMU bits are written only under their
  explicit opt-in. Every GS201 refusal writes nothing.
- The registry holds at most one device per name; unregister
  removes exactly that name.

## 5. Architecture notes (x86_64, aarch64)

- x86_64: full driver via I/O-port instructions. The TCO block
  is I/O space; only GCS, for NO_REBOOT on version 2, is mapped.
- aarch64: no iTCO device registers (there is no iTCO block on ARM
  platforms; SBSA/SP805 are a separate embedded lane). The i6300ESB
  binds wherever PCI does. The GS201 watchdogs bind from DT
  wherever the panther nodes appear; GIC routing of their
  interrupts is board wiring (M1), not yet registered.

## 6. Dependencies

- `narf_acpi` (WDDT), `narf_arch` (I/O ports, x86_64),
  `narf_init` (Stage::Device), `narf_lib` (IrqSafeSpinLock),
  `narf_kernel_test` (smokes), `narf_bus` + `narf_capabilities`
  (PCI), `narf_filesystem` (devfs, sysfs), `narf_power` (sleep,
  shutdown hooks), `narf_scheduler` + `narf_time` (keepalive task),
  `narf_drivers` (bound-driver list). Frame wires the crate in
  (dep + initcall enumeration + boot-time `parse_wddt`).

## 7. Stage assignment

Stage 5 "Silicon" (desktop bring-up): the watchdog is basic
recovery hygiene for boards and laptops, probed from firmware
tables like the other platform devices.

## 8. Open questions

- TCO versions 1 and 3 to 5 (before ICH6; Atom; Skylake and Kaby
  Lake): NO_REBOOT sits in PCI configuration space, the PMC or behind
  the hidden P2SB bridge. No device is registered there until the
  driver can reach it.
- PCI TCOBASE probe route (SMBus device config offset 0x50,
  EDC): for machines whose firmware omits WDDT. WDDT-first
  keeps this lane minimal.
- Pretimeout notification and its governors.
- AMD FCH (`sp5100_tco`): `narf_power::watchdog` has the register
  codec; a probe and a `WatchdogDevice` over it are missing.
- SBSA generic + SP805 watchdogs: embedded programme scope.
- GS201 remainder (#5681): silicon validation of the IRQ/clock
  wiring (counter-source mux selecting `watchdog_src` as
  wired), whether gs201 kept the gs101 PMU bits and the 16-bit
  counter, DBGACK masking, and the vendor windowed-watchdog
  mode. No device interaction has happened yet.
- WDDT `period_us` semantics: if a citable source pins its
  unit, the tick conversion can consume it instead of the
  fixed 0.6s EDC tick.
