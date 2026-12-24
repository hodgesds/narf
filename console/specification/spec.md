# console — Specification

> Status: **v1.0** (Stage 1 design lock). v0.2 specified the
> MMU-enable handoff; v1.0 locks the structured-log format,
> virtio-console redirection, and ABI versioning.

## 1. Purpose & scope

**Owns:** Early-boot serial output, panic sink, structured log-record
format. Later: kernel-facing `log` / `tracing` integration.

**Does NOT own:** Any user-visible shell or terminal; that's userspace.

## 2. Assumptions

- `boot/` passed us the serial base address (or we use a per-arch default).
- Output is best-effort; locking is coarse (a single global spinlock is
  fine for Stage 1).

## 3. Public interface

```rust
/// Called by `boot/` before the MMU is on. `base` is the physical
/// address of the UART MMIO register block (or a port number on x86_64
/// for legacy 0x3F8 UART).
pub fn early_init(base: PhysAddr, uart: UartKind);

/// `early_init` with the UART input clock in Hz when the platform
/// states one (aarch64: the devicetree's fixed-clock `uartclk`).
/// The PL011 backend derives baud divisors from it; `None` keeps
/// the QEMU virt 24 MHz assumption for a UART firmware left
/// disabled, and a firmware-enabled UART keeps its line settings.
/// `UartKind::Bcm2835Aux` (aarch64 mini-UART) never derives a
/// divisor here: the aux clock rate is unresolved this early, so
/// the firmware-programmed baud is preserved and only IRQ mask,
/// 8-bit line and RX/TX enable are written.
pub fn early_init_with_clock(base: PhysAddr, uart: UartKind, clock_hz: Option<u32>);

/// PL011 `(IBRD, FBRD)` for `baud` from `clock_hz`; `None` when
/// either is zero or the divisor does not fit.
pub fn pl011_baud_divisors(clock_hz: u32, baud: u32) -> Option<(u32, u32)>;

/// Called by `memory/` during MMU bring-up, *after* it has mapped
/// the UART's physical range into the kernel virtual address space
/// but *before* the final `CR3` write (x86_64) or `SCTLR_EL1.M=1`
/// (aarch64) that commits the new mapping as the sole translation.
///
/// Atomically swaps the console's base pointer from `PhysAddr` to
/// `VirtAddr` and flips an internal flag. After this call, `write_str`
/// uses the virtual mapping; before it, the physical one. Callers
/// MUST invoke this inside the MMU-bringup critical section — an
/// intervening `write_str` between "MMU on" and "base swapped" will
/// fault on the now-unmapped physical address.
pub fn remap_to_virtual(virt: VirtAddr);

pub fn write_str(s: &str);
pub fn write_str_level(level: u32, s: &str);
/// Physical console only (UART + FB hook); never enters the log store.
pub fn write_str_console_only(s: &str);
pub fn write_str_console_only_level(level: u32, s: &str);
pub struct Writer;              // fmt adapter → write_str
pub struct PriorityWriter<const LEVEL: u32>; // → write_str_level
pub struct ConsoleOnlyWriter;   // → write_str_console_only
pub fn panic_sink(info: &PanicInfo) -> !;
pub fn trap_sink(s: &str);
#[macro_export] macro_rules! klog { (...) => { ... } }

// Kernel log store (`console::klog`) — Linux printk ringbuffer semantics.
pub const LOG_BUF_SHIFT: u32 = 17;            // CONFIG_LOG_BUF_SHIFT default
pub const DEFAULT_LOG_BUF_LEN: usize = 1 << 17;
pub const PRINTKRB_RECORD_MAX: usize = 1024;  // record incl. NUL
pub const PRINTK_MESSAGE_MAX: usize = 2048;   // rendered record
pub const LOG_KERN: u8 = 0; pub const LOG_USER: u8 = 1;
pub const LOG_NEWLINE: u8 = 2; pub const LOG_CONT: u8 = 8;
pub enum KmsgRead { Record(usize), Empty, Dropped, TooSmall }
pub fn klog::record(s: &str);                      // DEFAULT_MESSAGE_LOGLEVEL
pub fn klog::record_level(level: u32, s: &str);
pub fn klog::emit(facility: u8, level: u8, text: &[u8]); // /dev/kmsg write
pub fn klog::first_seq() -> u64; pub fn klog::next_seq() -> u64;
pub fn klog::clear_seq() -> u64; pub fn klog::log_buf_len() -> usize;
pub fn klog::kmsg_read(cursor: &mut u64, out: &mut [u8]) -> KmsgRead;
pub fn klog::kmsg_poll(cursor: u64) -> Option<bool /* vanished */>;
pub fn klog::syslog_read(out: &mut [u8]) -> usize;
pub fn klog::syslog_read_all(out: &mut [u8], clear: bool) -> usize;
pub fn klog::syslog_all_size() -> usize;
pub fn klog::syslog_size_unread() -> usize;
pub fn klog::syslog_clear();
pub fn klog::text_since(seq: u64) -> Vec<u8>; pub fn klog::snapshot() -> Vec<u8>;
pub struct klog::Export { pub text: Vec<u8>, pub next_seq: u64, pub lost: u64 }
pub fn klog::export_since(seq: u64, max_bytes: usize, wait: bool) -> Option<Export>;
// Linux panic_notifier_list: run by panic_sink before the persist hook, and
// by the fatal CPU exception handlers, once the report is out.
pub type PanicNotifier = fn();
pub fn register_panic_notifier(notifier: PanicNotifier) -> bool;
pub fn run_panic_notifiers();
// Persistent-log sink: run last by panic_sink (Some(report)) and by
// narf_power::system::{reboot, power_off} (None).
pub type PersistHook = fn(Option<&[u8]>);
pub fn set_persist_hook(hook: PersistHook);
pub fn run_persist_hook(msg: Option<&[u8]>);
pub fn klog::set_clock(f: fn() -> u64);           // record timestamps (ns)
pub fn klog::memparse(s: &str) -> u64;
pub fn klog::log_buf_len_value(arg: &str, current: usize) -> Option<usize>;
pub fn klog::log_buf_len_setup(arg: &str);        // `log_buf_len=`
pub fn klog::setup_log_buf();                     // once the heap is live
pub fn klog::set_console_loglevel(level: u32);
// Framebuffer console text grid (cols, rows) → the console tty's winsize.
pub fn set_text_grid(cols: u32, rows: u32);          // 0 clears
pub fn text_grid() -> Option<(u16, u16)>;
pub fn set_text_grid_hook(hook: fn(u16, u16));       // called now + on change
// VT-switch repaint: the VT layer notifies on completed switches.
pub type VtSwitchHook = fn(u32);                  // newly active VT
pub fn set_vt_switch_hook(hook: VtSwitchHook);
pub fn notify_vt_switch(vt: u32);                 // no-op when uninstalled
pub fn take_vt_switch_hook() -> usize;            // test-only detach
pub fn restore_vt_switch_hook(prior: usize);
// VT screens: which VT's text is drawn, and where the other output goes.
pub fn shown_vt() -> (u32, bool);                 // VT, false in KD_GRAPHICS
pub fn set_shown_vt(vt: u32, text: bool);         // by the VT layer
pub fn write_vt_raw(vt: u32, bytes: &[u8]);       // a VT tty's write path
pub type VtPrepareHook = fn(u32);
pub type VtWriteHook = fn(u32, &[u8]);
pub fn set_vt_screen_hooks(prepare: VtPrepareHook, write: VtWriteHook);
pub fn prepare_vt(vt: u32);
```

`write_str` always records into the kernel log store, then applies Linux's
`message_level < console_loglevel` rule to physical UART/framebuffer output.
Legacy unlevelled `Writer` calls have `DEFAULT_MESSAGE_LOGLEVEL` priority.
The `quiet` boot token selects that threshold, suppressing routine boot and
runtime chatter; `debug` selects level 10, and `loglevel=N` selects an explicit
1..15 threshold in command-line order. Panic and fatal-trap sinks bypass this
filter and remain visible. The panic sink bypasses the store. `trap_sink`
and `TrapWriter` also record their text, so `dmesg`, `/dev/kmsg` and
persistent-log exports can retain CPU samples, watchdog reports and fatal
diagnostics without a serial connection. Trap text never waits for a store
lock held on its own CPU, and waits at most 2 ms for one held on another
(after one such wait expires, later trap text only tries the lock until any
writer gets it again — a CPU stopped with the lock held costs one wait).
Text the store refuses is counted, and the next stored record is preceded by
Linux's `** N printk messages dropped **` notice, so a loss is never silent.
Physical trap output reaches the UART one record at a time, like every other
console write: `trap_sink` takes the console lock ordinary writers hold for a
whole message, waiting only while its holder keeps finishing chunks (Linux
`console_trylock_spinning` / nbcon: an atomic context takes the console over
only from an owner that is stuck). It writes without the lock — accepting an
interleave over a deadlock — when this CPU holds it (the trap interrupted its
own write), when the system is panicking (`panic_sink` marks it before
stopping the other CPUs, which may hold it), or when the holder finished no
chunk for 20 ms; after such an expiry later trap text only tries the lock
until a writer takes it again, so a stuck holder costs one wait. The panic
report itself is written directly, never waiting. The framebuffer hook is
not used for trap text. This path never allocates, and keeps the ordinary record/continuation
format; trap-context text has its own continuation caller id per CPU (Linux
`printk_caller_id`), so it never extends a task's half-written line.

Every `fmt::Write` adapter (`Writer`, `PriorityWriter`, `ConsoleOnlyWriter`,
`TrapWriter`) overrides `write_fmt`: one `write!`/`writeln!` is formatted
into a per-CPU staging buffer (`RECORD_TEXT_MAX` bytes) and reaches its sink
as ONE string, so it is one record and one console write, never interleaved
with another CPU mid-line — Linux's `vprintk_store` formatting a printk into
its record before committing it. A message longer than the buffer continues
in `LOG_CONT` records; a writer nested on a CPU whose buffer is in use (an
NMI or fault during formatting) falls back to per-fragment writes.

The store is RECORD-based, like Linux's printk ringbuffer: each record has a
64-bit sequence number, a timestamp (`set_clock`, `narf_time::local_clock` as
printk; 0 until the clock is installed), facility, level, `LOG_*` flags and at most
`PRINTKRB_RECORD_MAX - 1` bytes of text. Kernel text is split into records at
`\n`; an unterminated fragment waits (unreadable) for the rest of its line, and
a line that outgrows a record, or is interrupted by an injected record,
continues in a new record flagged `LOG_CONT`. The text ring defaults to
`1 << CONFIG_LOG_BUF_SHIFT` = 128 KiB (Linux's Kconfig default, shipped by Arch);
the descriptor ring holds `log_buf_len >> 5` records. `log_buf_len=` follows
`log_buf_len_update`: `memparse`, clamp to 2 GiB, round up to a power of two,
taken only if larger than the current size; `setup_log_buf` allocates the new
rings once the heap is live and migrates every record with its sequence number.
`/dev/kmsg` renders a record as `"<prio>,<seq>,<ts_usec>,<flags>;<text>\n"`
(non-printables and `\` as `\xNN`); `syslog(2)` as
`"<prio>[%5lu.%06lu] <line>\n"` per line of the record. Debug streams such as
`syscall-trace` use `ConsoleOnlyWriter` so they never evict real messages.

`export_since` serves external log sinks (the FAT boot log): it renders
records from `seq` as `"[%5lu.%06lu] <text>\n"`, chunked by `max_bytes`
(always at least one record), and returns the next cursor and the number of
records already evicted. `wait == false` only tries the store lock, for the
panic path. The persist hook runs after the UART and framebuffer sinks, so a
stalled flush can never hide the panic report; the slot is taken before the
call so a panic inside the hook cannot recurse into it.

`register_panic_notifier` is for devices that tell a hypervisor the guest
died (pvpanic). A notifier runs on the dying CPU after the report reached the
UART and the framebuffer; the hypervisor may stop the machine there, so the
persist hook, which can stall, comes after it, as `kmsg_dump` does in Linux's
`panic()`. Each notifier is taken out of its slot before it runs, takes no
lock it would have to wait for, and allocates nothing. The table holds 8.

`set_panic_stop_hook(fn() -> (u64, u64))` installs the panic-time
`smp_send_stop` (x86_64: `narf_interrupts::x86_64::panic_stop`, installed with
the BSP's LAPIC). `panic_sink` runs it first, before any output: every other
online CPU is NMI'd into a permanent halt (bounded 1 s wait), so no CPU keeps
issuing filesystem or disk I/O after a panic. CPUs that do not acknowledge
are reported on the UART.

`set_text_grid` is how the console tty learns the framebuffer console's size,
Linux's `vc_cols`/`vc_rows` reaching `tty_do_resize` through `vc_do_resize`.
`narf_graphics::install_fb_console` publishes every new console's grid; the
userspace crate installs `narf_filesystem::console_tty::grid_changed` as the
hook at syscall init, which makes the grid the `TIOCGWINSZ` answer of
every `/dev/ttyN` (and of `/dev/console` and fds 0/1/2 when those are one) and
raises SIGWINCH on the foreground process group of each whose size changed. The hook is called right away with
the current grid, so installing it after the console came up loses nothing.
Without a framebuffer console the tty keeps 80x24.

`set_vt_switch_hook` is how the framebuffer console repaints on VT-switch
completion: the VT layer calls `notify_vt_switch` with the newly active VT
after the switch completes and the VT state lock is released, and the
installed hook puts the character grid of that VT on the screen, over whatever
the previous VT or scanout owner left in the pixels. The frame boot path installs
`narf_graphics::console::repaint_installed` as the hook alongside the FB
hook, so every console install carries the repaint with it. With no hook
installed (serial-only boot) the notification is a no-op, and the hook never
waits or re-enters VT state.

`write_vt_raw(vt, bytes)` draws the output of a VT's tty through the FB hook
while that VT is the one `shown_vt` names, its text is on the screen and the
hook is attached. Otherwise the `write` hook of `set_vt_screen_hooks` changes
only the screen kept for the VT, after the `prepare` hook, called with no console
lock held, made sure there is one. Kernel log text goes to the foreground VT, and
not to the framebuffer while that VT is in graphics mode; the panic report does
then too, unless a program has the display. The VT layer calls `set_shown_vt` under a lock of its own before
`notify_vt_switch`, also when the foreground VT enters or leaves graphics mode.

`dynamic_debug` is Linux dynamic debug (`lib/dynamic_debug.c`).
`pr_debug!(fmt, ..)`, `pr_debug!(class: "NAME", fmt, ..)` and
`dev_dbg!(driver, device, fmt, ..)` put a static `Callsite` (module = the
crate, `file!()`, enclosing function, `line!()`, format, class) in the
`narf.dyndbg` link section and print at `KERN_DEBUG` only while the site's
`p` flag is set (one relaxed load). `callsites()`, `exec_queries(text,
module)` (Linux query syntax: `file`/`func`/`line`/`module`/`format`/`class`
then `[+-=]` and `pmfsltd_`; the last error, else the sites matched),
`control_text()` (`ddebug_proc_show`), `apply_boot_params(cmdline)`
(`dyndbg=`, `<module>.dyndbg[=]`) and `set_tid_hook` (the `t` flag's id)
are the control surface; the `d` flag is stored but prints no stack.

### 3.1 MMU-enable handoff protocol

This is a Stage 1 correctness requirement. Exact sequence that
`memory/`'s MMU bring-up must perform:

1. Build the final page tables, including an identity map for the
   UART MMIO range *and* a kernel-virtual mapping for the same range
   (double-mapping is intentional and survives for one instruction).
2. Call `console::write_str("mmu: handoff...\n")` — output via
   physical base, guaranteed visible.
3. Execute the MMU-enable instruction sequence with interrupts
   disabled:
   - x86_64: load new `CR3`; in the first instructions after the
     load, call `console::remap_to_virtual(VIRT)`.
   - aarch64: write `TTBR0_EL1` / `TTBR1_EL1`, `TCR_EL1`,
     `MAIR_EL1`; `DSB ISHST; ISB`; set `SCTLR_EL1.M`; `ISB`;
     immediately call `console::remap_to_virtual(VIRT)`.
4. Tear down the identity map for the UART range (the kernel-virtual
   mapping is now sole).

After step 3, `write_str` dereferences a `VirtAddr`; before step 3,
a `PhysAddr`. The swap itself is one aligned pointer store — no
lock, no barrier beyond the ISB already required by the MMU bring-up.

If step 3 is not performed, the first post-MMU `write_str` or
`panic_sink` faults on the unmapped physical address, and the kernel
goes silent at the worst possible moment.

## 4. Invariants & safety properties

- `panic_sink` is signal-safe: no allocation, no locks held across call sites.
- Physical console output is serialised per `write_str` call (coarse lock).
  A log record never mixes CPUs: a fragment from another CPU commits the
  pending line and starts its own record (Linux `caller_id`), and the
  interrupted line resumes as a `LOG_CONT` record.
- Ring-buffer log with fixed size so a flood cannot exhaust memory; records
  are evicted whole, oldest first, and readers detect eviction by sequence
  number (`/dev/kmsg` `EPIPE`, `syslog` READ skips to the oldest record).
- The store lock is never held across allocation or console output; a
  per-CPU re-entrancy guard drops a record attempted from an NMI/fault on the
  CPU that holds it instead of deadlocking.
- **`write_str` dereferences whichever base the handoff flag
  currently selects.** The flag is an `AtomicUsize` (0 = phys, 1 = virt);
  the base pointer is an `AtomicPtr<u8>` loaded with `Ordering::Acquire`
  on every write. No race with `remap_to_virtual` is possible because
  the handoff runs with interrupts disabled on the BSP and APs have
  not yet been brought up at that point in boot.
- **Once `remap_to_virtual` has been called, it MUST NOT be called
  again in the same boot.** The console has exactly one VirtAddr for
  its lifetime (modulo Stage 3 virtio-console redirection, which
  closes the early UART rather than remapping it).

## 5. Architecture notes

### x86_64
- 16550A-compatible UART at `0x3F8` default; base overridable from cmdline.
- Bochs/QEMU `0xE9` port available as a secondary debug sink.

### aarch64
- PL011 UART on QEMU virt (MMIO at `0x0900_0000`).
- Real hardware: the UART `chosen.stdout-path` names via
  devicetree — PL011, or the BCM2835 mini-UART on a Raspberry Pi
  routing its console there; PL011 fallback when it names
  nothing usable.

## 6. Dependencies

- **Consumes:** `arch/` (MMIO + port I/O), `boot/` (base address).
- **Provides to:** everything (logging) and `frame/` (panic).
  **`memory/` is a first-class consumer of `remap_to_virtual`** —
  MMU bring-up cannot complete without calling it.

## 7. Stage assignment

Stage 1.

## 8. Resolved decisions

### 8.1 Structured log format (resolved)

**Decision:** **plain text + key=value pairs** for the wire
format; binary token stream is a separate fast-path for
high-volume sources (`tracing/` consumes this directly).

Plain-text format:

```text
TIMESTAMP_NS LEVEL DOMAIN COMPONENT: message {key1=val1 key2=val2}
```

- TIMESTAMP_NS is monotonic-ns at the log call site.
- LEVEL is one of `TRACE|DEBUG|INFO|WARN|ERROR|CRITICAL`.
- DOMAIN is the calling task's `DomainId`.
- COMPONENT is the calling crate (`narf-drivers-virtio-blk`).
- key=value pairs are space-separated, single-quoted on
  embedded whitespace.

Plain text was chosen over JSONL because:
- Easier to grep / awk on serial-only systems.
- Smaller overhead per line on the early-boot UART.
- The kvp section captures structure adequately.

Binary token stream is separate (`tracing/` ring buffers);
console is the human-readable surface.

### 8.2 virtio-console redirection (resolved)

**Decision:** **mandatory in Stage 3** via the
`Console::redirect_to_virtio` API.

When `bus/` probes a virtio-console device, `console/`
auto-redirects log output to it (in addition to the UART).
The redirected output is the same plain-text format. This
is what makes `cargo narf run run` show a clean kernel log
without serial-port plumbing.

The UART stays the primary; virtio-console is additive. If
virtio-console becomes unavailable (device removed, host
disconnect), log continues on UART without interruption.

## 9. ABI versioning

`console/` exports through SDK at `@v0`:

- `Writer` impl of `core::fmt::Write` (drivers use
  `writeln!(narf_console::Writer, ...)` for early-boot
  diagnostics; production code uses `tracing/` instead).
- The structured-log format above (parsers depend on this
  layout being stable).

`CONSOLE_ABI_MAJOR = 1`, `CONSOLE_ABI_MINOR = 0`. Adding a
log level or kvp delimiter is a major bump (parsers break).
Adding a new optional kvp on existing logs is freely allowed
(parsers ignore unknown keys).

## 10. Open questions

(none — all v0.2 questions resolved in §8)
