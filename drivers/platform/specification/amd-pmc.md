# AMD PMC (S0i3 hints)

## 1. Purpose and scope

`amd_pmc` sends the AMD SoC's power-management controller the S0i3 OS hint
around suspend-to-idle, after Linux's `drivers/platform/x86/amd/pmc/pmc.c`.
Without that hint the SoC never enters S0i3. It covers every root complex
that Linux's `pmc_pci_ids` lists. Raphael (0x14D8) and Phoenix (0x14E8) are
the Stage 5 targets, and Renoir/Cezanne (0x1630) shares their mailbox.

## 2. Assumptions

- The firmware exposes an ACPI PMC device (`AMDI0005`…`AMDI000C`,
  `AMD0004`, `AMD0005`) and an LPS0 device (`PNP0D80`), which
  `narf_power::lps0` attaches.
- The root complex 00:00.0 is enumerated, and its config window carries
  the SMN index/data pair (0x60/0x64).

## 3. Public interface

```rust
pub const ACPI_IDS: [&str; 10];
pub struct CpuInfo { pub message: u32, pub argument: u32, pub response: u32, pub os_hint: u32, pub scratch: Option<u32> }
pub enum PmcError { UnknownCpu(u16), NoS0i3, Absent, Timeout, Busy, Unknown, Failed(u32), Unsupported }
pub fn cpu_info(root_device: u16) -> Result<CpuInfo, PmcError>;   // amd_pmc_set_cpu_info
pub fn window(lo: u32, hi: u32) -> u64;                           // the SMN-reported base + 0x10000
pub trait Mailbox: amd_smu::SmuMailbox {                          // metrics table, FCH scratch byte
    // SmuMailbox: read32, write32, now_ns, set_wait_mode(WaitMode), usleep_range(min_us, max_us)
    fn map_table(&mut self, phys: u64) -> bool; fn table_read32(&mut self, offset: u64) -> u32; fn table_zero(&mut self);
    fn clear_fch_scratch_bit0(&mut self);
    // the smart trace buffer
    fn smn_write(&mut self, address: u32, value: u32) -> bool; fn smn_read(&mut self, address: u32) -> Option<u32>;
    fn map_stb(&mut self, phys: u64, len: u64) -> bool; fn copy_stb(&mut self, offset: u64, out: &mut [u8]);
}
pub fn send(mb, info, arg, msg) -> Result<(), PmcError>;          // amd_pmc_send_cmd
pub fn send_read(mb, info, arg, msg) -> Result<u32, PmcError>;    // ... with a data reply
pub struct Options { pub delay_suspend: i8, pub disable_workarounds: bool }  // amd_pmc.delay_suspend, amd_pmc.disable_workarounds
pub struct State { pub info, pub cpu, pub version, pub active_ips, pub table, pub first_check, pub quirk, pub options, pub stb }
pub fn smu_version(mb, st) -> Result<[u8; 4], PmcError>;         // program, major, minor, revision
pub fn setup_logging(mb, st) -> Result<(), PmcError>;            // amd_pmc_setup_smu_logging
pub struct Metrics { pub s0i3_last_entry_status: u32, pub timein_s0i3_lastcapture: u64 }
pub fn metrics(mb, st) -> Result<Metrics, PmcError>;             // get_metrics_table
pub fn czn_rtc_hint(mb, st, arg: u32) -> Result<u32, PmcError>;  // amd_pmc_verify_czn_rtc
pub fn idle_mask(mb, st) -> Result<u32, PmcError>;               // amd_pmc_idlemask_read
pub fn prepare(mb, st) -> Result<(), PmcError>;                  // amd_pmc_s2idle_prepare
pub struct Check { pub delayed: bool, pub idle_mask: Option<u32> }
pub fn check_needs_delay(st) -> bool;                             // amd_pmc_s2idle_check, before the msleep
pub fn check_idle_mask(mb, st) -> Option<u32>;                    // ... after it
pub fn check(mb, st) -> Check;                                    // both, with the delay through mb.usleep_range
pub fn restore(mb, st) -> (Result<(), PmcError>, Option<Metrics>); // amd_pmc_s2idle_restore
pub fn init() -> Result<(), PmcError>;                           // amd_pmc_probe + amd_pmc_quirks_init
pub fn bound() -> bool;
// amd_pmc_quirks (pmc-quirks.c)
pub struct Quirk { pub s2idle_bug_mmio: bool, pub spurious_8042: bool, pub need_suspend_delay: bool }
pub struct Dmi { pub sys_vendor, pub product_name, pub board_vendor, pub board_name, pub bios_version: String }
pub fn lookup(dmi: &Dmi) -> Option<(&'static str, Quirk)>;     // dmi_first_match(fwbug_list), 39 entries
pub fn read_dmi() -> Dmi;
```

`init` does the following:
- reads `AMD_PMC_BASE_ADDR_LO`/`_HI` over SMN and maps the mailbox window
  with Device attributes;
- looks the machine up in `fwbug_list` (skipped with
  `amd_pmc.disable_workarounds`);
- registers an `amd_pmc` handler with `narf_power::lps0`, and an `amd_pmc`
  hook with `narf_power::system_pm` (the suspend hold, below).

The handler's steps:
- **`prepare`:** marks the next `check` as the first of this suspend,
  resets and starts SMU logging, then sends the OS hint with 1.
- **`check`:** delays 2.5 s on every check after the first since
  `prepare` (`!is_first_check_after_suspend`: re-entry after an
  intermediate wakeup), and on the first if the `need_suspend_delay` quirk
  or `delay_suspend=1` asks for it; then reads the idle mask.
- **`restore`:** sends the hint with 0 and the log dump, reads the
  deepest-state metrics (it warns "Last suspend didn't reach deepest
  state"), then runs the `s2idle_bug_mmio` quirk.

Once bound it creates `/sys/kernel/debug/amd_pmc/` (Linux
`amd_pmc_dbgfs_register`, all 0644, no writes): `smu_fw_info` (the SMU
metrics table and the not-met time of each constraint IP block, by the
CPU's `soc15_ip_blk` table), `s0ix_stats` (the FCH S0i3 entry/exit
timestamps and the residency in µs) and, on a CPU with an idle-mask scratch
register, `amd_pmc_idlemask` (`SMU idlemask : 0x<mask>`). Each read is live.
`smu_fw_info` and `amd_pmc_idlemask` are async shows: the read awaits
`pmc.lock` and sleeps in its mailbox waits.

**Smart trace buffer** (`amd_pmc_stb.rs`, `mp1_stb.c`). `prepare` (after a hint
that went out), `check` and `restore` each write a mark into the firmware's log,
SMN register 0x03E30600, always. The parameters
`amd_pmc.enable_stb` and `amd_pmc.dump_custom_stb` are off by default and are in
`/sys/module/amd_pmc/parameters` (0644). With the first one set at the probe there
is `stb_read` (0644) in the debugfs directory:
- on Picasso, Cezanne, Van Gogh and 1Ah M80h it is the FIFO, 4096 words;
- on Rembrandt, Raphael, Phoenix and 1Ah M20h/M60h the firmware spills the log to
  DRAM. The probe asks for its place on a mailbox of its own (0xA20/0xA88/0xA80,
  or 0x524/0xA40/0x570 on model 44h of family 1Ah). A read gives the last 1 MiB,
  the oldest byte first, or with `dump_custom_stb` all but the last 1 MiB of that
  DRAM.

A failure at the probe is logged, and the driver goes on without the file.

**Trace buffer of the boot before** (`amd_pmc_mp2.rs`, `mp2_stb.c`). On a machine
with the PCI function 1022:172c, the MP2, there is `stb_read_previous_boot` (0644).
Its first read asks the MP2 for the log (2 or 16 KiB, by DMA, up to 1.6 s for the
answer); later reads give the same copy. An MP2 without a log fails the read with
`EBADMSG`.

**Locking.** `pmc.lock` is a `narf_lib::mutex::Mutex` (Linux `dev->lock`);
no mailbox transaction runs with interrupts masked for it. Its users:

| Caller | Context | Lock wait | Mailbox waits |
|---|---|---|---|
| debugfs read | system call, own stack | awaited (sleeps) | `usleep_range` sleeps (`WaitMode::current()`) |
| LPS0 `prepare` / `check` / `restore` | power-service executor poll, boot CPU; `check` in the park | none: the suspend hold | raw-counter spin (`WaitMode::Spin`) |
| s2idle prepare (`system_pm` hook, S0Idle) | the same task's async prepare | awaited, then held to the paired resume | — |
| `init` | initcall | uncontended | — |

The LPS0 hooks cannot sleep, and must not wait for a holder that sleeps on
their CPU (a reader parked in a mailbox wait would never run again). So the
s2idle prepare takes `pmc.lock` while the power task can still yield, and
the paired `resume_from_suspend` drops it. In between, the hooks use that
hold, and a debugfs read sleeps until the resume. Linux gets the same
exclusion from the freezer: no process runs to hold `dev->lock` there. The
synchronous `suspend_to_idle` (no async prepare; the kernel-test harness)
has no hold, and the hooks take the lock without sleeping. The 2.5 s
`check` delay runs between two lock sections, as Linux's `msleep(2500)`
runs outside `dev->lock`; under the hold it stays held, so no reader runs
before the resume. `narf_power::lps0::check` runs the handlers with
interrupts enabled, as `s2idle_loop` does, so the delay and the polls take
interrupts. They spin on the raw counter because the park has frozen
`CLOCK_MONOTONIC`.

## 4. Invariants

- One mailbox transaction at a time, under the driver's mutex
  (`pmc.lock`). No interrupt-masking lock is held across a mailbox wait.
- A context that cannot sleep never waits for `pmc.lock` while a sleeping
  holder may exist: the LPS0 hooks run on the suspend hold.
- Every timeout runs on `narf_time::raw_cycles`. The park has frozen
  `CLOCK_MONOTONIC`; the LPS0 hooks' waits spin on the raw counter, since a
  timer sleep there would never end.
- A message is written only after the previous response is non-zero.
  Every response wait is bounded at 1 s (`PMC_MSG_DELAY_MIN_US` ×
  `RESPONSE_REGISTER_LOOP_MAX`), with `usleep_range(13, 50)` between
  reads (`readx_poll_timeout`); a data reply waits
  `usleep_range(DELAY_MIN_US, 10 * DELAY_MAX_US)`.
- A failed hint is logged and never stops the suspend, as in Linux.
- On a machine with the `spurious_8042` quirk, and on an unlisted Renoir,
  Cezanne or Barcelo, the keyboard may not wake the machine
  (`amd_pmc_wa_irq1`): its `power/wakeup` is set to `disabled` in the
  `prepare` of every system sleep, before i8042 arms its line.
- Cezanne from SMU 64.53 (`czn_rtc_hint`): the seconds to the RTC's next alarm
  go into the hint's upper 16 bits and the RTC's own interrupt is turned off.
  An alarm less than 5 s or more than 65535 s away fails the hint, as in Linux.
  This is done only when the sleep can reach S0i3
  (`narf_power::s2idle::can_reach_deepest_state`), because the PMFW's timer wakes
  from S0i3 only. In a lighter sleep the alarm stays with the RTC.

## 5. Architecture

x86_64 only: the initcall is compiled out elsewhere. The mailbox offsets
come from `cpu_info`: 0x538/0x9BC/0x980, except 1Ah M20h/M60h (message
0x938) and M80h (0xA10/0xA18/0xA14).

## 6. Dependencies

`narf-power` (`lps0`, `system_pm`), `narf-aml` (the HID scan), `narf-bus`
(ECAM, root complex), `narf-memory` (`ioremap`), `narf-time`, `narf-lib`
(`mutex`), `narf-scheduler` (the wait-mode test), `narf-filesystem`
(`debugfs`, `wait_sync`).

## 7. Stage assignment

Stage 5 (Silicon): real S0ix on the AMD laptops and Raphael.

## 8. Open questions

- The 2.5 s `check` delay busy-waits (interrupts on) where Linux's
  `msleep` idles the CPU: the hooks run in an executor poll during the
  park, with no timer that could end a sleep.
