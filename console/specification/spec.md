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
/// Non-blocking write_str: false (nothing written) when the log-store
/// or console lock is held; for arbitrary-lock callers that defer.
pub fn try_write_str(s: &str) -> bool;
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
// The panic path (§3.2). A fatal CPU exception's handler calls
// begin_fatal_report, prints, and ends in fatal_exception.
pub fn begin_fatal_report();
pub fn fatal_exception(message: fmt::Arguments, exit_code: u32) -> !;
pub fn panicking() -> bool;                       // some CPU panics
pub fn panicking_here() -> bool;                  // this one does
pub fn may_not_wait() -> bool;                    // this CPU is dying: only try locks
pub type PanicStopHook = fn() -> (CpuMask, CpuMask); // (targeted, stopped)
pub fn set_panic_stop_hook(hook: PanicStopHook);
pub type PanicNotifier = fn();                    // Linux panic_notifier_list
pub fn register_panic_notifier(notifier: PanicNotifier) -> bool;
// Persistent-log sink that drives a disk by itself: the last saver of a panic,
// and run by narf_power::system::{reboot, power_off}.
pub enum PersistFlush<'a> { Panic(&'a str), Transition }
pub type PersistHook = fn(PersistFlush<'_>);
pub fn set_persist_hook(hook: PersistHook);
pub fn run_persist_hook(why: PersistFlush<'_>);
// panic=, oops=panic, panic_print=, panic_sys_info=, panic_console_replay and
// their sysctls
pub struct PanicParams { pub timeout: Option<i32>, pub on_oops: Option<i32>,
    pub print: Option<u64>, pub print_deprecated: bool,
    pub console_replay: Option<bool>, pub sys_info: Option<u64> }
pub fn PanicParams::parse<'a>(words: impl Iterator<Item = &'a str>) -> PanicParams;
pub fn panic_setup<'a>(words: impl Iterator<Item = &'a str>);
pub fn panic_timeout() -> i32; pub fn set_panic_timeout(seconds: i32);
pub fn panic_on_oops() -> i32; pub fn set_panic_on_oops(on: i32);
pub fn panic_print() -> u64; pub fn set_panic_print(mask: u64);
pub fn note_panic_print_deprecated();
pub fn panic_console_replay() -> bool; pub fn set_panic_console_replay(on: bool);
pub fn default_sys_info() -> u64; pub fn set_default_sys_info(mask: u64);
pub fn parse_sys_info(names: &str) -> u64;        // sys_info_parse_param
pub struct SysInfoNames(pub u64);                 // Display: "tasks,mem"
pub enum PanicRestart { Never, Now, After(u32) }
pub fn panic_restart(timeout: i32) -> PanicRestart;
pub type PanicRestartHook = fn(delay_secs: u32);
pub fn set_panic_restart_hook(hook: PanicRestartHook); // owned by narf-power
// `console::kmsg_dump`, Linux include/linux/kmsg_dump.h
pub enum kmsg_dump::KmsgDumpReason { Panic = 1, Oops, Emergency, Shutdown }
pub struct kmsg_dump::KmsgDumper {
    pub dump: fn(KmsgDumpReason), pub max_reason: Option<KmsgDumpReason> }
pub fn kmsg_dump::kmsg_dump_register(dumper: &'static KmsgDumper) -> bool;
pub fn kmsg_dump::kmsg_dump_unregister(dumper: &'static KmsgDumper) -> bool;
pub fn kmsg_dump::kmsg_dump(reason: KmsgDumpReason);
pub fn kmsg_dump::always_kmsg_dump() -> bool;     // printk.always_kmsg_dump
pub fn kmsg_dump::set_always_kmsg_dump(always: bool);
pub struct klog::KmsgDumpIter { pub cur_seq: u64, pub next_seq: u64 }
pub fn klog::kmsg_dump_rewind() -> KmsgDumpIter;
pub fn klog::kmsg_dump_get_buffer(iter: &mut KmsgDumpIter, buf: &mut [u8]) -> Option<usize>;
pub fn klog::set_clock(f: fn() -> u64);           // record timestamps (ns)
pub fn klog::memparse(s: &str) -> u64;
pub fn klog::log_buf_len_value(arg: &str, current: usize) -> Option<usize>;
pub fn klog::log_buf_len_setup(arg: &str);        // `log_buf_len=`
pub fn klog::setup_log_buf();                     // once the heap is live
pub fn klog::set_console_loglevel(level: u32);
pub fn klog::console_no_auto_verbose() -> bool;   // printk.console_no_auto_verbose
pub fn klog::set_console_no_auto_verbose(on: bool);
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
pub type VtWriteHook = fn(u32, &[u8]) -> (usize, Option<vt::VtEvent>); // taken, asked for
pub fn set_vt_screen_hooks(prepare: VtPrepareHook, write: VtWriteHook);
pub fn prepare_vt(vt: u32);
pub struct VtText { cols, rows, cursor, cells, chars }   // glyph and attribute; Unicode
pub struct VtTextOps { size, read, write, set_cursor, free, resize, draw }  // framebuffer console's
pub fn set_vt_text_ops(ops: &'static VtTextOps);
pub fn vt_text(vt: u32) -> Option<VtText>;        // /dev/vcs*
pub fn vt_text_size(vt: u32) -> Option<(u32, u32)>;  // columns, rows
pub fn vt_text_generation(vt: u32) -> u32;        // changes; 0: the foreground VT
pub static VT_TEXT_WAIT: WaitQueue;               // pollers of /dev/vcs*
pub fn flush_vt_text_wakeups();                   // from an executor pump
pub fn draw_pending_vt();                         // from an executor pump: echo
pub fn write_vt_text(vt: u32, first: usize, cells: &[u16], mask: u16);
pub fn set_vt_cursor(vt: u32, col: u32, row: u32);
pub fn free_vt(vt: u32);                          // VT_DISALLOCATE
pub fn resize_vt_text(vt: u32, cols: u32, rows: u32) -> Option<bool>;  // VT_RESIZE
// What the VT layer and the framebuffer console share.
pub fn vt::screen_map() -> [u16; 256];            // the map of ESC ( K
pub fn vt::screen_map_entry(byte: u8) -> u16;
pub fn vt::set_screen_map(map: &[u16; 256]);
pub fn vt::byte_to_unicode(byte: u8) -> u32;
pub fn vt::unicode_to_byte(c: u32) -> Option<u8>;
pub struct vt::VtAnswer;                          // new(&[u8]), as_bytes()
pub enum vt::VtEvent { Answer, Keyboard, ResetKeyboard, Lamps, Switch, Bell, BlankAfter,
                       PowerDownAfter, Unblank }  // what VT output asks of the VT layer
pub const vt::KBD_KEYPAD, KBD_CURSOR, KBD_REPEAT, KBD_NEWLINE: u8;
pub fn vt::set_event_hook(hook: fn(u32, VtEvent));
pub fn vt::set_size_hook(hook: fn(u32, u16, u16)); // a VT's columns and rows
pub fn vt::size_changed(vt: u32, cols: u32, rows: u32);
pub fn vt::has_framebuffer() -> bool;             // nobody took it
pub fn vt::drawing() -> bool;                     // and the VT is in text mode
pub fn vt::take_returned() -> bool;               // it came back since the last call
pub struct vt::VtFont { width, height, count, pitch, data }
pub enum vt::VtFontError { NoConsole, Invalid, TooHigh, Unknown }
pub struct vt::VtFontOps { font, set_font, set_named_font, map, set_map, glyph, palette,
                           set_palette }          // KDFONTOP, *_UNIMAP, *_CMAP
pub fn vt::set_font_ops(ops: &'static VtFontOps);
pub fn vt::font_ops(vt: u32) -> Option<&'static VtFontOps>;
pub fn vt::refresh(vt: u32);                      // after a change through them
// The cursor of the text console: its timer's task waits here while nothing blinks.
pub static vt::CURSOR_WAIT: WaitQueue;
pub fn vt::cursor_may_blink() -> bool;            // /sys/class/graphics/fbcon/cursor_blink
pub fn vt::set_cursor_blink(on: bool);
pub fn vt::cursor_blink() -> i32;
pub fn vt::set_cursor_timer(on: bool);            // by the console: the timer runs
pub fn vt::want_cursor_timer();                   // by the console: it is to
pub struct vt::VtSelectOps { select, point, bytes, modes }  // TIOCLINUX: selection
pub fn vt::set_select_ops(ops: &'static VtSelectOps);
pub fn vt::select_ops() -> Option<&'static VtSelectOps>;
pub fn vt::kmsg_vt() -> u32;                      // where kernel messages go; 0: foreground
pub fn vt::set_kmsg_vt(vt: u32);                  // TIOCL_SETKMSGREDIRECT
pub fn vt::blanked() -> bool;                     // the console shows an empty screen
pub fn vt::set_blanked(on: bool);                 // from the next draw on
pub fn vt::redraw();
```

`write_str` always records into the kernel log store, then applies Linux's
`message_level < console_loglevel` rule to physical UART/framebuffer output.
Legacy unlevelled `Writer` calls have `DEFAULT_MESSAGE_LOGLEVEL` priority.
The `quiet` boot token selects that threshold, suppressing routine boot and
runtime chatter; `debug` selects level 10, and `loglevel=N` selects an explicit
1..15 threshold in command-line order. Panic and fatal-trap sinks bypass this
filter and remain visible, and both are in the store (§3.2). `trap_sink`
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
report itself is written directly, never waiting. The framebuffer hook gets
trap text only between `begin_fatal_report` and the end, each message after the
UART had it. This path never
allocates, and keeps the ordinary record/continuation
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
panic path.

`set_text_grid` is how the console tty learns the framebuffer console's size,
Linux's `vc_cols`/`vc_rows` reaching `tty_do_resize` through `vc_do_resize`.
`narf_graphics::install_fb_console` publishes every new console's grid; the
userspace crate installs `narf_filesystem::console_tty::grid_changed` as the
hook at syscall init, which makes the grid the `TIOCGWINSZ` answer of
every `/dev/ttyN` (and of `/dev/console` and fds 0/1/2 when those are one) and
raises SIGWINCH on the foreground process group of each whose size changed. The hook is called right away with
the current grid, so installing it after the console came up loses nothing.
Without a framebuffer console the tty keeps 80x24. A VT whose text has a size of its
own, from another font or `VT_RESIZE`, gets that through `vt::set_size_hook`.

`set_vt_switch_hook` is how the framebuffer console repaints on VT-switch
completion: the VT layer calls `notify_vt_switch` with the newly active VT
after the switch completes and the VT state lock is released, and the
installed hook puts the character grid of that VT on the screen, over whatever
the previous VT or scanout owner left in the pixels. The frame boot path installs
`narf_graphics::console::repaint_installed` as the hook alongside the FB
hook, so every console install carries the repaint with it. With no hook
installed (serial-only boot) the notification is a no-op, and the hook never
waits or re-enters VT state.

`write_vt_raw(vt, bytes)` gives the output of a VT's tty to the `write` hook of
`set_vt_screen_hooks`, after the `prepare` hook, called with no console
lock held, made sure that the VT has a screen. The hook changes cells in memory, up to
64 bytes a call. `VtTextOps::draw` then draws what changed, with no console lock held, if
the VT is the one `shown_vt` names and `vt::drawing()`; a caller with interrupts masked
leaves it to `draw_pending_vt`. The hook ends a call early after a byte that asks for
something (`vt::VtEvent`), which goes to the hook of `vt::set_event_hook` before the
rest is written. That one may be called with the locks of the tty held, so it neither
waits nor takes them. Kernel log text goes to the foreground VT through the FB hook, the
same way, and not while that VT is in graphics mode, or to the one that `vt::kmsg_vt`
names; the panic report does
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

### 3.2 The panic path

A Rust panic (`panic_sink`) and a fatal CPU exception (`fatal_exception`) end
the same way, in the order of Linux's `vpanic`. The first CPU to come in owns
the panic (`narf_lib::panic_cpu`, `lib/` §3.16). Another CPU that panics
meanwhile halts (`panic_smp_self_stop`). The owner masks its interrupts, raises
the console's loglevel to 15 (`console_verbose`, unless it is 0 or
`printk.console_no_auto_verbose` is set; a fatal exception does so before its
own report), stops the other CPUs through the stop hook (bounded at 1 s; x86_64
by NMI, aarch64 by SGI), writes the report into a static buffer of 4 KiB, and
takes these steps:

1. the report to the UART;
2. the report to the framebuffer;
3. after an exception, `kmsg_dump(Oops)` (`oops_exit`);
4. the report into the log store, at level 0;
5. the panic notifiers, for devices that tell a hypervisor (pvpanic), each
   once: the hypervisor may stop the machine here;
6. what `panic_print` asks for (`sys_info`);
7. `kmsg_dump(Panic)`;
8. with `panic_console_replay`, the whole log once more on the UART and the
   framebuffer;
9. the persist hook, which drives a disk by polling and may stall;
10. after an exception, the hypervisor's exit device with the handler's code;
11. the restart that `panic=` asks for;
12. `---[ end Kernel panic - not syncing: <message> ]---`, and a halt.

Each step is counted before it runs. A fault or a panic inside a step comes
back in on the same CPU, prints one line that names the step, and goes on with
the next step. So a broken saver costs its own output and no other. A step that
spins on a lock of a stopped CPU is given up in the same way.

`panic_print` (`panic_print=`, `kernel.panic_print`, or by name
`panic_sys_info=`, `kernel.panic_sys_info`) has Linux's bits. When it is 0,
`kernel.kernel_sys_info` counts. `mem` prints the free memory of each node, and
bit 5 is `panic_console_replay`. LINUX-GAP: the other bits are kept and shown,
and the panic says that it has no report for them. The lists of tasks, timers
and locks take locks that a stopped CPU may hold, and there is no backtrace of
all CPUs outside the stall watchdog.

After `kernel.panic` (`panic=N`) seconds the machine restarts: N < 0 is at
once, 0 is never and the default. `Rebooting in N seconds..` is printed first.
The restart itself is `narf_power::reboot`'s. `kernel.panic_on_oops` and
`oops=panic` are kept and shown and change nothing.

LINUX-GAP: a fatal exception in the kernel is always a panic. Linux ends the
task and goes on unless `panic_on_oops` is set. NARF cannot undo what the
stopped code did, and it may hold any lock. So there is no `pause_on_oops`,
which keeps a second oops from scrolling the first one off the screen.

LINUX-GAP: NARF has no `WARN()` and no taint flags, so there is no
`panic_on_warn`, `kernel.warn_limit` or `panic_on_taint`. There is no crash
kernel, so `panic_force_cpu` and `crash_kexec_post_notifiers` do not exist.

LINUX-GAP: after the last line Linux enables interrupts, and a restart by SysRq
still works. Here the CPU halts with interrupts masked. NARF's SysRq has the
task list only, and a task runs it.

The log store has a lock, where Linux's ring is lockless. The panicking CPU
only tries it. When it is taken and every other CPU has stopped, the holder
can never run again, and the panicking CPU uses the store without the lock. It
does not while the store's rings are being replaced (`setup_log_buf`). When a
CPU did not stop and holds the lock, the store is left alone, and the persist
hook gets the report itself (`PersistFlush::Panic(report)`, otherwise empty).

`kmsg_dump` calls every registered dumper whose `max_reason` covers the reason.
The default is up to `Oops`, or everything with `printk.always_kmsg_dump`. A
dumper reads the log with `kmsg_dump_rewind` and `kmsg_dump_get_buffer`, which
fills a buffer with whole records, the newest block first. Besides the panic
path, `narf_power` dumps `Shutdown` after the devices are shut down, and
`Emergency` before a restart without a shutdown.

## 4. Invariants & safety properties

- The panic path (`panic_sink`, `fatal_exception`) allocates nothing, waits for
  no lock, and never returns. The persist hook alone goes through code that
  allocates and locks. It runs after every other saver, allocates from memory
  that its installer set aside (`memory/` panic reserve), and is given up when a
  lock stays held. No lock is held from one step to the next.
- Only the CPU that owns the panic, and only once every other online CPU has
  stopped, uses the log store without its lock.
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
  nothing usable and no devicetree (or an EFI handoff) is
  present. A devicetree describing no usable UART selects
  `UartKind::None` (no-op backend; Pixel 7/GS201, #5675) rather
  than poking QEMU's PL011 address on hardware where that is a
  different device; the framebuffer console hook is then the
  only physical output.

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
