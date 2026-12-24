// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-console — early boot serial, panic sink, MMU-enable handoff.
//!
//! Spec: `console/specification/spec.md` §3 + §3.1. Stage-1 scope: 16550A
//! on x86_64, PL011 or BCM2835 mini-UART on aarch64, plus
//! `remap_to_virtual` so `memory/`'s MMU bring-up doesn't silently
//! kill the UART.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, OnceLock};
use narf_memory::{PhysAddr, VirtAddr};

pub mod dynamic_debug;
pub mod klog;

#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64 as backend;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64 as backend;

/// UART hardware variant. `boot/` picks this from platform detection.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum UartKind {
    /// 16550A UART on x86_64. `base` is treated as an I/O port number
    /// (typically 0x3F8) rather than an MMIO address.
    Uart16550,
    /// PL011 UART on aarch64. `base` is an MMIO address.
    Pl011,
    /// BCM2835/BCM2711 mini-UART on aarch64 (Raspberry Pi `uart1`).
    /// `base` is an MMIO address. The early backend preserves the
    /// firmware-programmed baud: the aux clock rate is not known
    /// before the clock framework, so no divisor is derived here.
    Bcm2835Aux,
}

/// PL011 baud divisors `(IBRD, FBRD)` for `baud` from a UARTCLK of
/// `clock_hz`: the divisor is `clock_hz / (16 * baud)`, IBRD its
/// integer part and FBRD the fraction in 64ths, rounded (ARM PrimeCell
/// UART (PL011) TRM, baud rate generation; Linux `pl011`'s
/// `pl011_set_termios` computes the same pair). `None` when the clock
/// or baud is zero, or the integer part does not fit IBRD's 16 bits
/// or is zero (a clock too slow for the baud).
pub fn pl011_baud_divisors(clock_hz: u32, baud: u32) -> Option<(u32, u32)> {
    if clock_hz == 0 || baud == 0 {
        return None;
    }
    // Divisor in 64ths: clock_hz * 64 / (16 * baud), rounded.
    let scaled = (u64::from(clock_hz) * 4 + u64::from(baud) / 2) / u64::from(baud);
    let ibrd = scaled / 64;
    let fbrd = scaled % 64;
    if ibrd == 0 || ibrd > 0xffff {
        return None;
    }
    Some((ibrd as u32, fbrd as u32))
}

/// Handoff flag state. The console stores this as an `AtomicUsize` so the
/// (base pointer, selection) pair is observable coherently across a single
/// `Acquire` load inside `write_str`.
const HANDOFF_PHYS: usize = 0;
const HANDOFF_VIRT: usize = 1;

/// Static console state. A single global is fine — Stage 1 is BSP-only and
/// we hold the write lock for the whole `write_str`.
struct Console {
    kind: OnceLock<UartKind>,
    handoff: AtomicUsize,
    base: AtomicPtr<u8>,
    lock: IrqSafeSpinLock<()>,
}

impl core::fmt::Debug for Console {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Console")
            .field("kind", &self.kind.get())
            .field("handoff", &self.handoff.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

static CONSOLE: Console = Console {
    kind: OnceLock::new(),
    handoff: AtomicUsize::new(HANDOFF_PHYS),
    base: AtomicPtr::new(core::ptr::null_mut()),
    lock: IrqSafeSpinLock::new(()),
};

/// Called by `boot/` before the MMU is on.
///
/// - `base` is physical: on x86_64 this is *actually* the I/O port number
///   (the `Uart16550` backend ignores the MMIO interpretation and reads
///   `base.raw() as u16`); on aarch64 it's the MMIO address of the PL011
///   register block.
/// - `kind` selects the backend.
///
/// Idempotent against repeated `early_init` calls with the same args
/// (re-initialising the FIFO / line control); calling with a different
/// `kind` panics because the whole console already committed to one UART.
pub fn early_init(base: PhysAddr, kind: UartKind) {
    early_init_with_clock(base, kind, None);
}

/// [`early_init`] with the UART's input clock in Hz, when the platform
/// states one (the devicetree's fixed-clock `uartclk` on aarch64).
/// The PL011 backend derives its baud divisors from it instead of
/// assuming QEMU virt's 24 MHz; `None` keeps that assumption for a
/// UART the firmware left disabled, and a UART the firmware already
/// enabled keeps its line settings either way.
pub fn early_init_with_clock(base: PhysAddr, kind: UartKind, clock_hz: Option<u32>) {
    // First caller records the kind; subsequent callers just re-init the
    // hardware. Kind mismatch panics (no valid reason to switch UARTs
    // mid-boot).
    if let Some(existing) = CONSOLE.kind.get() {
        assert_eq!(
            *existing, kind,
            "console::early_init: cannot switch UART kind mid-boot"
        );
    } else {
        let _ = CONSOLE.kind.set(kind);
    }
    CONSOLE
        .base
        .store(base.as_mut_ptr::<u8>(), Ordering::Release);
    CONSOLE.handoff.store(HANDOFF_PHYS, Ordering::Release);

    // SAFETY: the caller has supplied a real UART base; hardware
    // programming is idempotent on the 16550A / PL011.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        backend::init(base.raw() as usize, kind, clock_hz);
    }
}

/// Called by `memory/` inside the MMU-bring-up critical section. See
/// `console/` §3.1. Atomically swaps the base pointer from phys to virt
/// and flips the handoff flag.
///
/// Precondition: interrupts are disabled; the kernel has exactly one CPU
/// online; `virt` maps the same UART region as the original phys base.
pub fn remap_to_virtual(virt: VirtAddr) {
    // §4 invariant: remap_to_virtual MUST NOT be called twice.
    let prev = CONSOLE.handoff.swap(HANDOFF_VIRT, Ordering::AcqRel);
    assert_eq!(
        prev, HANDOFF_PHYS,
        "console::remap_to_virtual called more than once"
    );
    CONSOLE
        .base
        .store(virt.as_mut_ptr::<u8>(), Ordering::Release);
}

/// Write a string through the active backend. Blocks on a coarse lock to
/// prevent interleaved output across CPUs (harmless on Stage 1's single CPU,
/// correct when AP bring-up lands in Stage 2).
pub fn write_str(s: &str) {
    write_str_level(klog::DEFAULT_MESSAGE_LOGLEVEL, s);
}

/// Write a priority-tagged kernel message. The kernel log store always
/// receives it; only physical console fan-out is filtered by
/// `console_loglevel`.
pub fn write_str_level(level: u32, s: &str) {
    // Record into the kernel log store *first*, before taking the console
    // lock. klog uses its own IrqSafe lock and never writes to the console
    // while holding it, so the two locks are never nested.
    klog::record_level(level, s);

    // Existing unlevelled Writer/klog call sites are INFO-equivalent. The
    // store above always receives them; quiet/loglevel only controls
    // physical UART and framebuffer-console emission. Panic and trap sinks
    // bypass this path and therefore remain visible at every log level.
    write_console_level(level, s);
}

/// Write to the physical console (UART + framebuffer hook) ONLY — the text
/// never enters the kernel log store, so `dmesg`, `/dev/kmsg` and
/// `syslog(2)` never see it.
///
/// For high-volume debug streams (the `syscall-trace` feature's per-syscall
/// lines) that would otherwise evict every real kernel message from the
/// store within seconds. Filtered by `console_loglevel` at
/// `DEFAULT_MESSAGE_LOGLEVEL`, exactly like the `write_str` it replaces.
pub fn write_str_console_only(s: &str) {
    write_console_level(klog::DEFAULT_MESSAGE_LOGLEVEL, s);
}

/// [`write_str_console_only`] at an explicit message level.
pub fn write_str_console_only_level(level: u32, s: &str) {
    write_console_level(level, s);
}

// ── Console ownership ───────────────────────────────────────────────
//
// `CONSOLE.lock` is held for a whole message, so ordinary writers emit whole
// records. Trap text (the stall watchdog, CPU samples, fatal reports) must
// not deadlock on it — the CPU it runs on may hold it, mid-write — so it used
// to skip it and wrote the UART directly, mixing its bytes into whatever
// another CPU was printing. Linux serialises console output per record and
// lets an atomic context take a console over only from a holder that is
// stuck (nbcon ownership; `console_trylock_spinning` hands the lock over from
// a printing owner instead of failing). Trap text now does the same: it
// waits for the lock while the holder makes progress, and writes without it
// only when the holder is this CPU, has made no progress for
// [`TRAP_CONSOLE_STALL_NS`], or the system is panicking.

/// The CPU holding `CONSOLE.lock`, plus one; 0 while it is free.
static CONSOLE_OWNER: AtomicUsize = AtomicUsize::new(0);

/// Chunks written to the console by the holder of `CONSOLE.lock`: a waiting
/// trap writer sees a holder that is still printing.
static CONSOLE_PROGRESS: AtomicUsize = AtomicUsize::new(0);

/// A trap writer's wait expired on a holder that made no progress (one that
/// died or stopped holding the lock); later trap text only tries the lock
/// until a writer takes it again, so a stuck holder costs one wait.
static TRAP_CONSOLE_EXPIRED: AtomicBool = AtomicBool::new(false);

/// The panic path is running: trap text never waits for the console (the
/// CPUs it stopped may hold it).
static PANICKING: AtomicBool = AtomicBool::new(false);

/// How long a holder of the console may go without finishing a chunk before
/// trap text stops waiting for it. A chunk is [`MASKED_CHUNK`] bytes, about
/// 1.4 ms at 115200 baud.
const TRAP_CONSOLE_STALL_NS: u64 = 20_000_000;

/// Bound for [`TRAP_CONSOLE_STALL_NS`] before the record clock is installed.
const TRAP_CONSOLE_STALL_SPINS: u32 = 1 << 22;

/// `CONSOLE.lock`, with its holder published for trap writers.
struct ConsoleGuard {
    _lock: narf_lib::sync::IrqSafeSpinLockGuard<'static, ()>,
}

impl Drop for ConsoleGuard {
    fn drop(&mut self) {
        // Runs before the lock field is released.
        CONSOLE_OWNER.store(0, Ordering::Release);
    }
}

fn own_console(lock: narf_lib::sync::IrqSafeSpinLockGuard<'static, ()>) -> ConsoleGuard {
    CONSOLE_OWNER.store(narf_lib::percpu::current_cpu() + 1, Ordering::Release);
    if TRAP_CONSOLE_EXPIRED.load(Ordering::Relaxed) {
        TRAP_CONSOLE_EXPIRED.store(false, Ordering::Relaxed);
    }
    ConsoleGuard { _lock: lock }
}

fn lock_console() -> ConsoleGuard {
    own_console(CONSOLE.lock.lock())
}

fn try_lock_console() -> Option<ConsoleGuard> {
    CONSOLE.lock.try_lock().map(own_console)
}

/// The console for one record of trap text, or `None` to write without it:
/// when this CPU holds it (the trap interrupted its own write), when the
/// system is panicking, or when its holder has finished no chunk for
/// [`TRAP_CONSOLE_STALL_NS`]. Otherwise waits for it, answering
/// TLB-shootdown and membarrier requests meanwhile, as `lock()` does.
fn lock_console_for_trap() -> Option<ConsoleGuard> {
    if let Some(g) = try_lock_console() {
        return Some(g);
    }
    if PANICKING.load(Ordering::Acquire)
        || TRAP_CONSOLE_EXPIRED.load(Ordering::Relaxed)
        || CONSOLE_OWNER.load(Ordering::Acquire) == narf_lib::percpu::current_cpu() + 1
    {
        return None;
    }
    let mut progress = CONSOLE_PROGRESS.load(Ordering::Relaxed);
    let mut since = klog::now_ns();
    let mut spins: u32 = 0;
    loop {
        core::hint::spin_loop();
        if let Some(g) = try_lock_console() {
            return Some(g);
        }
        spins = spins.wrapping_add(1);
        if spins & 0xFF == 0 {
            narf_lib::sync::service_masked_work();
        }
        let now = CONSOLE_PROGRESS.load(Ordering::Relaxed);
        if now != progress {
            progress = now;
            since = klog::now_ns();
            spins = 0;
            continue;
        }
        let stalled = if since != 0 {
            klog::now_ns().saturating_sub(since) >= TRAP_CONSOLE_STALL_NS
        } else {
            spins >= TRAP_CONSOLE_STALL_SPINS
        };
        if stalled || PANICKING.load(Ordering::Acquire) {
            TRAP_CONSOLE_EXPIRED.store(true, Ordering::Relaxed);
            return None;
        }
    }
}

fn write_console_level(level: u32, s: &str) {
    if !klog::console_allows(level) {
        return;
    }

    let _g = lock_console();
    let kind = match CONSOLE.kind.get() {
        Some(k) => *k,
        None => return, // pre-init; silently drop
    };
    let base = CONSOLE.base.load(Ordering::Acquire) as usize;
    write_chunked(s.as_bytes(), |chunk| {
        uart_tap(chunk);
        // SAFETY: `kind` + `base` were published via Release by `early_init`
        // or `remap_to_virtual`, and we hold the coarse lock; the backend
        // methods themselves uphold the compiler_fence discipline.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            backend::write_bytes(base, kind, chunk);
        }
    });
}

mod chunk_tests;
mod trap_lines_tests;

/// Longest run of bytes written to the UART and the framebuffer between two
/// [`narf_lib::sync::service_masked_work`] calls. `CONSOLE.lock` masks IRQs,
/// so a CPU writing the console cannot take a TLB-shootdown or membarrier
/// IPI, and the peer that sent it waits for its acknowledgement. 16 bytes is
/// ~1.4 ms of polled output at 115200 baud.
const MASKED_CHUNK: usize = 16;

/// Send `bytes` to the UART (through `uart`) and the framebuffer hook in
/// chunks of at most [`MASKED_CHUNK`] bytes, each ending early after a line
/// feed (a framebuffer scroll is the costliest step), and service masked
/// work between chunks. Linux keeps these windows short the same way: the
/// uart driver writes under its port lock a FIFO at a time, and fbcon draws
/// under the sleeping `console_lock` with IRQs enabled.
///
/// The framebuffer shows the foreground VT, which gets this text too, unless a
/// program has the VT in graphics mode (`vt_console_print`). While a program has
/// the framebuffer, the text only goes to the screen kept for the VT.
fn write_chunked(bytes: &[u8], mut uart: impl FnMut(&[u8])) {
    let (vt, text) = shown_vt();
    let keep = if text && FB_HOOK.load(Ordering::Acquire) == 0 {
        VT_WRITE_HOOK.load(Ordering::Acquire)
    } else {
        0
    };
    write_chunked_sinks(
        bytes,
        |chunk| {
            uart(chunk);
            if keep != 0 {
                // SAFETY: stored as `VtWriteHook as usize` by
                // `set_vt_screen_hooks`; fn pointers and usize share size and
                // alignment.
                let write: VtWriteHook = unsafe { core::mem::transmute(keep) };
                write(vt, chunk);
            }
        },
        text,
    );
}

/// [`write_chunked`] with the framebuffer fan-out optional: `fb == false`
/// sends the chunks to `uart` only.
fn write_chunked_sinks(bytes: &[u8], mut uart: impl FnMut(&[u8]), fb: bool) {
    let h = if fb {
        FB_HOOK.load(Ordering::Acquire)
    } else {
        0
    };
    let mut rest = bytes;
    while !rest.is_empty() {
        let limit = rest.len().min(MASKED_CHUNK);
        let end = rest[..limit]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(limit, |i| i + 1);
        let (chunk, tail) = rest.split_at(end);
        uart(chunk);
        CONSOLE_PROGRESS.fetch_add(1, Ordering::Relaxed);
        // Fan out to the framebuffer-console hook when installed. It parses
        // the stream byte by byte with persistent state, so chunking is
        // invisible to it.
        if h != 0 {
            // SAFETY: stored as `FbHook as usize` in `set_fb_hook`.
            let f: FbHook = unsafe { core::mem::transmute(h) };
            f(chunk);
        }
        rest = tail;
        if !rest.is_empty() {
            narf_lib::sync::service_masked_work();
        }
    }
}

/// Write bytes to the console EXACTLY as given, with no LF expansion.
///
/// This is the userspace-write sink: `uart_write` rather than
/// `uart_console_write`. The tty layer has already run OPOST over these
/// bytes, so the CR (if ONLCR asked for one) is present already and the
/// backend must not add a second. `write_str` remains the printk/panic
/// path and keeps its unconditional CR, exactly as Linux's console write
/// does (`drivers/tty/serial/serial_core.c:2081`).
///
/// The original, unprocessed text is what belongs in the kernel log, so
/// callers that want a klog record pass it themselves; this function does
/// not record, because CR bytes in the dmesg ring help nobody.
pub fn write_bytes_raw(bytes: &[u8]) {
    let _g = lock_console();
    let kind = match CONSOLE.kind.get() {
        Some(k) => *k,
        None => return, // pre-init; silently drop
    };
    let base = CONSOLE.base.load(Ordering::Acquire) as usize;
    write_chunked(bytes, |chunk| {
        uart_tap(chunk);
        // SAFETY: `kind` + `base` were published via Release by `early_init`
        // or `remap_to_virtual`, and we hold the coarse lock.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            backend::write_bytes_opts(base, kind, chunk, false);
        }
    });
}

/// [`write_bytes_raw`] to the UART only: the `ttyS0` tty's write path
/// (`uart_write`). A serial tty's output belongs to the serial line, not to
/// the framebuffer console the VTs draw on, exactly as on Linux, where only
/// the kernel log (printk) reaches every registered console.
pub fn write_uart_raw(bytes: &[u8]) {
    let _g = lock_console();
    let kind = match CONSOLE.kind.get() {
        Some(k) => *k,
        None => return, // pre-init; silently drop
    };
    let base = CONSOLE.base.load(Ordering::Acquire) as usize;
    write_chunked_sinks(
        bytes,
        |chunk| {
            uart_tap(chunk);
            // SAFETY: `kind` + `base` were published via Release by
            // `early_init` or `remap_to_virtual`, and we hold the coarse lock.
            unsafe {
                backend::write_bytes_opts(base, kind, chunk, false);
            }
        },
        false,
    );
}

/// The write path of the tty of VT `vt` (`con_write`). The output is drawn if
/// that VT's text is on the screen, and otherwise only changes the screen the
/// framebuffer console keeps for the VT (`con_should_update`): the VT is in the
/// background or in graphics mode, or a program has taken the framebuffer
/// ([`fb_take_for_user`]). It is never copied to the UART, as on Linux.
/// `CONSOLE.lock` serializes it with printk, whose text goes to the same
/// framebuffer, and with [`set_shown_vt`].
pub fn write_vt_raw(vt: u32, bytes: &[u8]) {
    prepare_vt(vt);
    let _g = lock_console();
    if shown_vt() == (vt, true) && FB_HOOK.load(Ordering::Acquire) != 0 {
        write_chunked_sinks(bytes, |_| {}, true);
        return;
    }
    let raw = VT_WRITE_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: stored as `VtWriteHook as usize` by `set_vt_screen_hooks`;
        // fn pointers and usize share size and alignment.
        let write: VtWriteHook = unsafe { core::mem::transmute(raw) };
        write_chunked_sinks(bytes, |chunk| write(vt, chunk), false);
    }
}

/// Enable RX-data-available IRQ on the active UART. After this
/// call, the chipset asserts the platform's UART IRQ line
/// (typically ISA IRQ 4 for COM1) when bytes arrive — caller
/// is responsible for routing that IRQ through the IOAPIC and
/// installing a handler that drains via `try_read_byte` before
/// turning this on.
///
/// No-op when the console isn't initialised yet.
#[cfg(target_arch = "x86_64")]
pub fn enable_rx_irq() {
    let _g = lock_console();
    let kind = match CONSOLE.kind.get() {
        Some(k) => *k,
        None => return,
    };
    let base = CONSOLE.base.load(Ordering::Acquire) as usize;
    if base == 0 {
        return;
    }
    // SAFETY: kind + base published Release; lock held; backend
    // call is a single port write.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        backend::enable_rx_irq(base, kind);
    }
}

/// Non-blocking single-byte read from the active UART, or `None` if
/// nothing is queued (RX FIFO empty / pre-init / unknown kind). Used
/// by the kernel's serial-input pump (registered as a sleep_pump
/// from `frame/bare_main.rs`) to drain typed bytes from `qemu -serial
/// stdio` and from the platform serial port on real hardware, then
/// push them onto `narf_input::GLOBAL_RING` as `InputEvent::AsciiByte`.
///
/// Holds the same coarse `CONSOLE.lock` as `write_str` so the RX read
/// doesn't tear against a concurrent TX (only matters when the pump
/// runs alongside another CPU writing — single-CPU today).
pub fn try_read_byte() -> Option<u8> {
    let _g = lock_console();
    read_byte_locked()
}

/// Non-blocking variant: drain one RX byte only if the console lock is
/// FREE, returning `None` immediately when another CPU holds it.
///
/// The serial-input `sleep_pump` runs on EVERY core's EVERY park, and
/// `CONSOLE.lock` is a single coarse lock shared with `write_str`. On a
/// many-core box running a thread-dense workload (KDE Plasma: dozens of
/// threads parking on futexes/poll thousands of times a second across
/// all vCPUs), the blocking `try_read_byte` turns every park into a
/// contended acquire — a thundering herd that serialises the whole
/// machine through one lock (measured: ~28% of all CPU spinning here
/// under Plasma, second only to idle). The pump is a DEFENSIVE BACKSTOP;
/// IRQ 4 is the primary RX path, so a skipped pump cycle costs nothing —
/// the IRQ (or the next uncontended park) delivers the byte. Skipping on
/// contention removes the herd entirely.
pub fn try_read_byte_uncontended() -> Option<u8> {
    let _g = try_lock_console()?;
    read_byte_locked()
}

/// Read one RX byte with `CONSOLE.lock` already held.
fn read_byte_locked() -> Option<u8> {
    let kind = *CONSOLE.kind.get()?;
    let base = CONSOLE.base.load(Ordering::Acquire) as usize;
    if base == 0 {
        return None;
    }
    // SAFETY: kind + base were published via Release by `early_init`
    // / `remap_to_virtual`; the caller holds the coarse lock; the
    // backend's `try_read_byte` is a one-shot LSR/FR + RBR/DR read with
    // no TX side effects.
    // SAFETY: Valid memory or trusted environment
    unsafe { backend::try_read_byte(base, kind) }
}

/// A kernel test's view of the UART: called with every run of bytes, in the
/// order the console hands them to the UART, just before they are written
/// (before `\n` → `\r\n` expansion). Lets a test see what a serial reader
/// would, for instance whether two CPUs' lines came out whole. Unset outside
/// tests, which costs each write one load.
pub type UartTap = fn(&[u8]);

/// Stored as `UartTap as usize`; 0 = none.
static UART_TAP: AtomicUsize = AtomicUsize::new(0);

/// Install (or with `None` remove) the [`UartTap`]; returns the previous one.
#[doc(hidden)]
pub fn __test_set_uart_tap(tap: Option<UartTap>) -> Option<UartTap> {
    let prev = UART_TAP.swap(tap.map_or(0, |t| t as usize), Ordering::AcqRel);
    // SAFETY: only this function stores the slot, from a `UartTap`.
    (prev != 0).then(|| unsafe { core::mem::transmute::<usize, UartTap>(prev) })
}

#[inline]
fn uart_tap(bytes: &[u8]) {
    let t = UART_TAP.load(Ordering::Acquire);
    if t != 0 {
        // SAFETY: stored as `UartTap as usize` in `__test_set_uart_tap`.
        let f: UartTap = unsafe { core::mem::transmute(t) };
        f(bytes);
    }
}

/// Type of the optional framebuffer fan-out callback. Boot-time
/// install only; no per-call allocation.
pub type FbHook = fn(&[u8]);

/// Stored as `FbHook as usize` so the static can sit alongside the
/// other AtomicUsize hooks without a Mutex.
static FB_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the FB-console fan-out. Frame's boot path calls this
/// after `graphics::install_fb_console` succeeds.
pub fn set_fb_hook(hook: FbHook) {
    FB_HOOK.store(hook as usize, Ordering::Release);
}

/// Text grid of the framebuffer console, `cols << 16 | rows`; 0 while no
/// framebuffer console exists (serial only).
///
/// Linux keeps this as `vc->vc_cols` / `vc->vc_rows` and pushes it to the
/// tty with `vc_do_resize` → `tty_do_resize` whenever fbcon's mode or font
/// changes. Here the producer is `narf_graphics::install_fb_console` and
/// the consumer is the console tty (`narf_filesystem::console_tty`), which
/// reports it through `TIOCGWINSZ`. Neither crate can see the other, so
/// the grid meets here.
static TEXT_GRID: AtomicU32 = AtomicU32::new(0);

/// `fn(cols, rows)` told about every grid change; 0 = none installed.
static TEXT_GRID_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Publish the framebuffer console's text grid, calling the installed grid
/// hook when it changed. A zero dimension clears the grid.
pub fn set_text_grid(cols: u32, rows: u32) {
    let packed = if cols == 0 || rows == 0 {
        0
    } else {
        (cols.min(u16::MAX as u32) << 16) | rows.min(u16::MAX as u32)
    };
    if TEXT_GRID.swap(packed, Ordering::AcqRel) != packed {
        notify_text_grid(packed);
    }
}

/// The framebuffer console's text grid as `(cols, rows)`; `None` when there
/// is no framebuffer console.
pub fn text_grid() -> Option<(u16, u16)> {
    unpack_text_grid(TEXT_GRID.load(Ordering::Acquire))
}

/// Install the grid-change hook. It is called at once with the current
/// grid when there is one, so a consumer installed after the framebuffer
/// console came up still learns its size.
pub fn set_text_grid_hook(hook: fn(u16, u16)) {
    TEXT_GRID_HOOK.store(hook as usize, Ordering::Release);
    notify_text_grid(TEXT_GRID.load(Ordering::Acquire));
}

fn unpack_text_grid(packed: u32) -> Option<(u16, u16)> {
    (packed != 0).then_some(((packed >> 16) as u16, packed as u16))
}

fn notify_text_grid(packed: u32) {
    let Some((cols, rows)) = unpack_text_grid(packed) else {
        return;
    };
    let raw = TEXT_GRID_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: stored as `fn(u16, u16) as usize` by `set_text_grid_hook`;
        // fn pointers and usize share size and alignment.
        let hook: fn(u16, u16) = unsafe { core::mem::transmute(raw) };
        hook(cols, rows);
    }
}

/// Type of the VT-switch repaint hook: called with the newly active VT
/// number whenever a virtual-terminal switch completes. Boot-time install
/// only; no per-call allocation. The frame boot path installs
/// `narf_graphics::console::repaint_installed` here alongside the FB hook,
/// so a completed switch puts the character grid of the VT on the screen, over
/// the previous VT's text and whatever a scanout owner left in the pixels.
/// The hook runs after the VT state lock is released, must only repaint,
/// and must neither wait nor re-enter VT state.
pub type VtSwitchHook = fn(u32);

/// Stored as `VtSwitchHook as usize`; 0 = none.
static VT_SWITCH_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the VT-switch repaint hook. Installing after the framebuffer
/// console came up loses nothing: switches before installation had no
/// console to repaint, and the next switch notifies the hook.
pub fn set_vt_switch_hook(hook: VtSwitchHook) {
    VT_SWITCH_HOOK.store(hook as usize, Ordering::Release);
}

/// Notify the installed VT-switch hook that VT `vt` just became active, or
/// left graphics mode.
/// No-op when no hook is installed (serial-only boot). Called by the VT
/// layer (`narf_filesystem::vt`) from `notify_switch`, after the switch
/// completed and the VT state lock was released.
pub fn notify_vt_switch(vt: u32) {
    let raw = VT_SWITCH_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: stored as `VtSwitchHook as usize` by `set_vt_switch_hook`;
        // fn pointers and usize share size and alignment.
        let hook: VtSwitchHook = unsafe { core::mem::transmute(raw) };
        hook(vt);
    }
}

/// Set in [`SHOWN_VT`] while the VT is in graphics mode.
const SHOWN_GRAPHICS: u32 = 1 << 31;

/// The VT in the foreground, as the console output paths see it.
static SHOWN_VT: AtomicU32 = AtomicU32::new(1);

/// The VT whose output belongs on the screen, and whether that is its text;
/// `false` while the VT is in graphics mode (`KD_GRAPHICS`). VT 1 at boot.
pub fn shown_vt() -> (u32, bool) {
    let shown = SHOWN_VT.load(Ordering::Acquire);
    (shown & !SHOWN_GRAPHICS, shown & SHOWN_GRAPHICS == 0)
}

/// Record what [`shown_vt`] answers. No console write is under way while it
/// changes, so a write goes to one VT's screen as a whole. The VT layer calls
/// this before [`notify_vt_switch`], and does not let two calls overtake each
/// other.
pub fn set_shown_vt(vt: u32, text: bool) {
    let _g = lock_console();
    let shown = if text { vt } else { vt | SHOWN_GRAPHICS };
    SHOWN_VT.store(shown, Ordering::Release);
}

/// See [`set_vt_screen_hooks`].
pub type VtPrepareHook = fn(u32);
/// See [`set_vt_screen_hooks`].
pub type VtWriteHook = fn(u32, &[u8]);

/// Stored as `VtPrepareHook as usize` and `VtWriteHook as usize`; 0 = none.
static VT_PREPARE_HOOK: AtomicUsize = AtomicUsize::new(0);
static VT_WRITE_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the framebuffer console's side of the VT screens that are not
/// drawn. `write` changes the screen kept for a VT; it runs under the console
/// lock and must neither print nor wait. `prepare` makes sure that a VT has
/// such a screen; it runs with no console lock held, and may allocate.
pub fn set_vt_screen_hooks(prepare: VtPrepareHook, write: VtWriteHook) {
    VT_PREPARE_HOOK.store(prepare as usize, Ordering::Release);
    VT_WRITE_HOOK.store(write as usize, Ordering::Release);
}

/// Atomically replace the VT screen hooks by a token from an earlier call, or
/// by none with `(0, 0)`, and return the previous ones. Test-only.
#[doc(hidden)]
pub fn __test_swap_vt_screen_hooks(token: (usize, usize)) -> (usize, usize) {
    (
        VT_PREPARE_HOOK.swap(token.0, Ordering::AcqRel),
        VT_WRITE_HOOK.swap(token.1, Ordering::AcqRel),
    )
}

/// Have the framebuffer console keep a screen for VT `vt`. No-op without one.
pub fn prepare_vt(vt: u32) {
    let raw = VT_PREPARE_HOOK.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: stored as `VtPrepareHook as usize` by
        // `set_vt_screen_hooks`; fn pointers and usize share size and
        // alignment.
        let prepare: VtPrepareHook = unsafe { core::mem::transmute(raw) };
        prepare(vt);
    }
}

/// Atomically detach the VT-switch hook and return its prior value as an
/// opaque token. Tests restore it with [`restore_vt_switch_hook`].
#[must_use = "the returned token must be passed to restore_vt_switch_hook"]
pub fn take_vt_switch_hook() -> usize {
    VT_SWITCH_HOOK.swap(0, Ordering::AcqRel)
}

/// Re-install a previously-detached VT-switch hook. Pass the value returned
/// by [`take_vt_switch_hook`]; passing 0 leaves the hook unset.
pub fn restore_vt_switch_hook(prior: usize) {
    VT_SWITCH_HOOK.store(prior, Ordering::Release);
}

/// Atomically detach the current FB-console fan-out and return its
/// prior value as an opaque token. Subsequent kernel prints stay on
/// the serial / UART backend until [`restore_fb_hook`] is called
/// with the returned token.
///
/// Used by FB-handle owners (e.g. a userspace process that opened a
/// scanout via `Syscall::FbConnect`) to take exclusive ownership of
/// the framebuffer for the lifetime of the handle, so kernel
/// console glyphs don't paint over the user's pixels.
#[must_use = "the returned token must be passed to restore_fb_hook on disconnect"]
pub fn take_fb_hook() -> usize {
    FB_HOOK.swap(0, Ordering::AcqRel)
}

/// Re-install a previously-detached FB hook. Pass the value returned
/// by [`take_fb_hook`]; passing 0 leaves the hook unset (e.g. if no
/// FB console was ever installed).
pub fn restore_fb_hook(prior: usize) {
    FB_HOOK.store(prior, Ordering::Release);
}

/// True while a userspace scanout owner (a DRM master compositor, or a
/// `Syscall::FbConnect` handle holder) has taken the framebuffer. The FB
/// status-panel / cursor painters in `narf_fb` consult this and suppress
/// themselves so they don't paint kernel chrome over the user's pixels.
static FB_USER_OWNED: AtomicBool = AtomicBool::new(false);
/// Token saved by [`fb_take_for_user`] so [`fb_release_from_user`] can put
/// the console FB hook back exactly as it was.
static FB_USER_SAVED_HOOK: AtomicUsize = AtomicUsize::new(0);
/// One change of owner at a time, so that the hook that one puts away is there
/// for the next to put back.
static FB_OWNER: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// A userspace scanout owner takes the framebuffer: detach the console FB
/// hook (kernel glyphs stop painting) and flag ownership so `narf_fb`'s
/// status-panel + cursor painters suppress themselves. Idempotent — a
/// second take while already owned is a no-op, so the DRM blit path may
/// call it on every page flip.
pub fn fb_take_for_user() {
    // Called on every page flip too: the software cursor is redrawn over
    // the new frame.
    note_cursor_change();
    let _owner = FB_OWNER.lock();
    if FB_USER_OWNED.swap(true, Ordering::AcqRel) {
        return; // already owned
    }
    let prior = take_fb_hook();
    FB_USER_SAVED_HOOK.store(prior, Ordering::Release);
}

/// Hand the framebuffer back to the kernel console: re-attach the FB hook
/// and clear the ownership flag. Idempotent — releasing when not owned is
/// a no-op. Called when the last DRM master node closes, and when a VT whose
/// text belongs on the screen comes to the foreground. True if somebody had it:
/// the screen shows their last frame until the caller has it painted.
pub fn fb_release_from_user() -> bool {
    note_cursor_change();
    let _owner = FB_OWNER.lock();
    if !FB_USER_OWNED.swap(false, Ordering::AcqRel) {
        return false; // wasn't owned
    }
    let prior = FB_USER_SAVED_HOOK.swap(0, Ordering::AcqRel);
    restore_fb_hook(prior);
    true
}

/// Whether a userspace scanout owner currently holds the framebuffer.
pub fn fb_user_owned() -> bool {
    FB_USER_OWNED.load(Ordering::Acquire)
}

// ── Compositor pointer cursor ──────────────────────────────────────────
//
// A userspace compositor that owns the scanout (weston drm-backend) draws
// its pointer through the DRM cursor ioctl (DRM_IOCTL_MODE_CURSOR{,2}).
// NARF has no hardware cursor plane, so the DRM bridge funnels that state
// here and `narf_fb`'s cursor renderer composites a sprite from it. This
// crate is the neutral meeting point: `narf-drivers-gpu` (the DRM bridge)
// and `narf-fb` (the renderer) both depend on it, but a direct dep between
// them would cycle.
static CURSOR_X: AtomicUsize = AtomicUsize::new(0);
static CURSOR_Y: AtomicUsize = AtomicUsize::new(0);
static CURSOR_VISIBLE: AtomicBool = AtomicBool::new(false);
/// Set the first time the compositor drives the cursor through the DRM
/// ioctl. Until then the renderer falls back to the kernel pointer
/// position (the global input ring) so the user still gets a tracking
/// pointer even when the compositor's own input path isn't wired up.
static CURSOR_MANAGED: AtomicBool = AtomicBool::new(false);
/// Set the first time the compositor *shows* a real cursor (`MODE_CURSOR_BO`
/// with a non-zero handle). A compositor with no cursor theme (kwin on a
/// rootfs that ships no Xcursor set) only ever *hides* the HW cursor — that
/// still flips `CURSOR_MANAGED`, which would otherwise suppress the kernel's
/// input-driven fallback pointer and leave the user with no pointer at all.
/// Gating "the compositor owns the cursor" on this flag keeps the fallback
/// alive for that case while still yielding to a compositor that draws its own.
static CURSOR_EVER_SHOWN: AtomicBool = AtomicBool::new(false);

/// Bumped by every change the cursor renderer must redraw for (a cursor
/// ioctl, a flip, an ownership change); its waker sleeps on it.
static CURSOR_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static CURSOR_WAKER: IrqSafeSpinLock<Option<core::task::Waker>> = IrqSafeSpinLock::new(None);

fn note_cursor_change() {
    CURSOR_GEN.fetch_add(1, Ordering::AcqRel);
    let waker = CURSOR_WAKER.lock().take();
    if let Some(w) = waker {
        w.wake();
    }
}

/// Generation of cursor-relevant changes (see [`set_cursor_waker`]).
pub fn cursor_generation() -> u64 {
    CURSOR_GEN.load(Ordering::Acquire)
}

/// Wake `waker` (once) at the next cursor ioctl, page flip or scanout
/// ownership change — what the cursor renderer redraws for.
pub fn set_cursor_waker(waker: &core::task::Waker) {
    let mut g = CURSOR_WAKER.lock();
    if !g.as_ref().is_some_and(|w| w.will_wake(waker)) {
        *g = Some(waker.clone());
    }
}

/// Move the compositor cursor to scanout pixel `(x, y)` (sprite top-left).
/// Called from the DRM `DRM_MODE_CURSOR_MOVE` path.
pub fn user_cursor_move(x: u32, y: u32) {
    CURSOR_X.store(x as usize, Ordering::Release);
    CURSOR_Y.store(y as usize, Ordering::Release);
    CURSOR_MANAGED.store(true, Ordering::Release);
    note_cursor_change();
}

/// Show the compositor cursor (`DRM_MODE_CURSOR_BO` with a non-zero handle).
pub fn user_cursor_show() {
    CURSOR_VISIBLE.store(true, Ordering::Release);
    CURSOR_MANAGED.store(true, Ordering::Release);
    CURSOR_EVER_SHOWN.store(true, Ordering::Release);
    note_cursor_change();
}

/// Hide the compositor cursor (`DRM_MODE_CURSOR_BO` with handle 0).
pub fn user_cursor_hide() {
    CURSOR_VISIBLE.store(false, Ordering::Release);
    CURSOR_MANAGED.store(true, Ordering::Release);
    note_cursor_change();
}

/// Current compositor-cursor state: `(x, y, visible, managed)`. When
/// `managed` is false the compositor has never driven the cursor, so the
/// renderer should fall back to the kernel pointer position.
pub fn user_cursor_state() -> (u32, u32, bool, bool) {
    (
        CURSOR_X.load(Ordering::Acquire) as u32,
        CURSOR_Y.load(Ordering::Acquire) as u32,
        CURSOR_VISIBLE.load(Ordering::Acquire),
        CURSOR_MANAGED.load(Ordering::Acquire),
    )
}

/// Whether the compositor has ever shown a real cursor via `MODE_CURSOR_BO`.
/// The FB renderer treats the compositor as owning the pointer only when this
/// is true; a compositor that only ever hides the HW cursor (no cursor theme)
/// leaves this false, so the kernel's input-driven fallback pointer stays live.
pub fn user_cursor_ever_shown() -> bool {
    CURSOR_EVER_SHOWN.load(Ordering::Acquire)
}

/// Generation counter bumped every time a userspace compositor blits a full
/// frame over the scanout (the DRM `SETCRTC` / page-flip path in
/// `drivers-gpu::drm_ioctl_bridge::blit_to_scanout`). The FB cursor renderer
/// watches this: a bump means the frame under the pointer sprite was
/// repainted, so the pixels it snapshotted before drawing are now stale — it
/// must drop that snapshot *without* restoring it (the blit already painted
/// the clean background) and re-composite the sprite over the fresh frame.
/// Without this the compositor's repaint erased the pointer and the renderer,
/// seeing no cursor *move*, never redrew it — the pointer went invisible.
static SCANOUT_GEN: AtomicUsize = AtomicUsize::new(0);

/// Bump the scanout generation. Called after a full-frame compositor blit.
pub fn bump_scanout_gen() {
    SCANOUT_GEN.fetch_add(1, Ordering::Release);
}

/// Current scanout generation. See [`bump_scanout_gen`].
pub fn scanout_gen() -> usize {
    SCANOUT_GEN.load(Ordering::Acquire)
}

/// Panic sink — no allocation, no re-entry, lock-free.
///
/// Bypasses the regular `CONSOLE.lock` because the panicking
/// CPU may already hold it (e.g. panicked mid-`write_str`); a
/// blocking lock attempt would deadlock against itself. Writes
/// directly to the UART backend AND to the framebuffer hook
/// (when installed) so the message reaches both serial and the
/// laptop screen.
///
/// Re-entrance guard: `IN_PANIC` short-circuits a recursive
/// panic (e.g. if the FB hook panics during its own write) so
/// we don't loop forever.
pub fn panic_sink(info: &core::panic::PanicInfo<'_>) -> ! {
    use core::sync::atomic::AtomicBool;

    static IN_PANIC: AtomicBool = AtomicBool::new(false);
    if IN_PANIC.swap(true, Ordering::AcqRel) {
        // Recursive panic — just halt without trying to log
        // anything new.
        narf_arch::halt_forever();
    }
    // From here no console output waits for the console lock: the CPUs
    // stopped below may hold it.
    PANICKING.store(true, Ordering::Release);

    // Stop every other CPU before anything else (Linux `panic()` →
    // `smp_send_stop()`): from here on no other CPU runs a task, so none
    // keeps issuing filesystem or disk I/O against state this panic has
    // declared inconsistent. Lock-free; bounded by its own wait.
    run_panic_stop_hook();

    // Status-panel diag: latch the panic location into the shared
    // diag state so the FB status panel turns red and shows a
    // compact marker (file/line hashed into a u64). First-only
    // semantics inside latch_panic mean the panic that caused us
    // is preserved even if the FB hook or RBP walk below tries to
    // re-panic. Atomic-only — no allocation, no lock acquisition.
    {
        let mut marker: u64 = 0;
        if let Some(loc) = info.location() {
            // Cheap FNV-1a 64 of file path + line. Compact enough
            // for the panel; the operator can grep the kernel for
            // the matching file/line later.
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for b in loc.file().as_bytes() {
                h ^= *b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01B3);
            }
            h ^= loc.line() as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
            marker = h;
        }
        narf_memory::diag::latch_panic(marker);
    }

    // Format into a small fixed-size buffer + emit to both
    // sinks. Using `core::fmt::Write` against a stack buffer
    // avoids allocation and avoids the CONSOLE.lock path.
    struct StackBuf {
        bytes: [u8; 1024],
        len: usize,
    }
    impl fmt::Write for StackBuf {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            for &b in s.as_bytes() {
                if self.len < self.bytes.len() {
                    self.bytes[self.len] = b;
                    self.len += 1;
                }
            }
            Ok(())
        }
    }

    let mut buf = StackBuf {
        bytes: [0; 1024],
        len: 0,
    };
    let _ = writeln!(buf, "\n*** KERNEL PANIC ***");
    let _ = writeln!(buf, "{info}");
    // The KASLR offset, so the slid addresses below can be symbolised
    // (`cargo narf build kallsyms --print-slide`). Linux prints it from its panic
    // notifier and nowhere else; the boot log deliberately does not carry
    // it. Early in the report so the fixed-size buffer cannot cut it off.
    let _ = writeln!(buf, "{}", narf_memory::kaslr::KernelOffset::current());
    // Best-effort RBP-chain walk. Rust kernels keep frame pointers
    // by default; each frame is `[saved_rbp, return_addr]`. Stop at
    // null / unaligned / outside [0xffff_8000_0000_0000, 0xffff_ffff_ffff_ffff]
    // to avoid a fault during panic.
    #[cfg(target_arch = "x86_64")]
    {
        let _ = writeln!(buf, "  backtrace (return addresses):");
        let mut rbp: u64;
        let mut rsp: u64;
        // SAFETY: reading rbp is always legal at CPL=0.
        unsafe {
            core::arch::asm!("mov {}, rbp", out(reg) rbp, options(nostack, preserves_flags));
            core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nostack, preserves_flags));
        }
        let _ = writeln!(buf, "    rbp={:#x} rsp={:#x}", rbp, rsp);
        for depth in 0..16 {
            // Require a kernel HIGH-HALF rbp before dereferencing it.
            //
            // This also accepted low-half values, for "pre-Wave-2 stack swap"
            // frames. That allowance is both obsolete and actively harmful:
            //
            //   * obsolete, because `boot.S` switches rsp to the slid high-half
            //     alias (`add rsp, KERNEL_VIRT_BASE + slide`) BEFORE it calls
            //     `_start_rust`, so no Rust frame ever runs on a low stack; and
            //   * harmful, because `init_mmu` unmaps the low identity window
            //     apart from the AP trampoline. A stale low value that happens
            //     to be 8-aligned and outside the canonical hole — 0x400040, say
            //     — then passes every check here and faults when read. That
            //     fault happens INSIDE the panic handler, so it replaces the
            //     panic message with a bare #PF report and the original reason
            //     for the panic is lost entirely. It cost a boot-failure
            //     diagnosis on a 32 GiB machine, where the real panic was never
            //     printed.
            //
            // The stack scan below starts from rsp and is unaffected, so a panic
            // that reaches here with an unusable rbp still gets a backtrace.
            if rbp == 0 || rbp & 0x7 != 0 || rbp < 0xffff_8000_0000_0000 {
                break;
            }
            // SAFETY: rbp validated above; reading [rbp + 8] is the
            // return address of the current frame, [rbp] is the
            // saved rbp.
            // SAFETY: Valid memory or trusted environment
            let (next_rbp, ret_addr): (u64, u64) = unsafe {
                let frame = rbp as *const u64;
                (frame.read_volatile(), frame.add(1).read_volatile())
            };
            let _ = writeln!(buf, "    #{depth} {ret_addr:#018x}");
            if next_rbp <= rbp {
                // Walk only goes deeper; loop detection.
                break;
            }
            rbp = next_rbp;
        }
        // Stack-scan fallback: release builds omit frame pointers (rbp==0
        // above), so also scan the stack from rsp for words that land in the
        // kernel .text — approximate return addresses to symbolize with
        // addr2line (`+off` from __text_start). Same technique as the trap
        // handler; the only backtrace that works after a Rust panic! in a
        // frame-pointer-less build.
        extern "C" {
            static __text_start: u8;
            static __text_end: u8;
        }
        let tstart = core::ptr::addr_of!(__text_start) as u64;
        let tend = core::ptr::addr_of!(__text_end) as u64;
        if tend > tstart && rsp != 0 && rsp & 0x7 == 0 {
            let _ = writeln!(
                buf,
                "  backtrace (stack words in kernel .text [{tstart:#x}..{tend:#x}], +off = addr2line):"
            );
            let mut printed = 0u32;
            for i in 0..256u64 {
                if printed >= 24 {
                    break;
                }
                // SAFETY: rsp is the live (aligned) kernel stack pointer; the
                // window stays on the current stack. Fatal path — best effort.
                let v = unsafe { core::ptr::read_volatile((rsp + i * 8) as *const u64) };
                if v >= tstart && v < tend {
                    let _ = writeln!(buf, "    [{:#06x}] {v:#018x}  (+{:#x})", i * 8, v - tstart);
                    printed += 1;
                }
            }
        }
    }
    let msg = &buf.bytes[..buf.len];

    panic_uart_emit(msg);

    // Direct call into the FB hook, also lock-free.
    let h = FB_HOOK.load(Ordering::Acquire);
    if h != 0 {
        // SAFETY: stored as `FbHook as usize` in `set_fb_hook`.
        let f: FbHook = unsafe { core::mem::transmute(h) };
        f(msg);
    }

    // Every screen has the message; a hypervisor may stop the machine here.
    run_panic_notifiers();

    // Last: the persistent-log sink. It may touch storage and is the only
    // step that can stall, so the message is already on every screen.
    run_persist_hook(Some(msg));

    narf_arch::halt_forever();
}

/// The panic report's UART write: direct to the backend, no lock — the
/// panicking CPU may hold the console lock (it panicked mid-write), and the
/// CPUs the panic stopped may too. Interleaving with a CPU still printing is
/// accepted over deadlocking; the panic stops the others first.
fn panic_uart_emit(msg: &[u8]) {
    if let Some(kind) = CONSOLE.kind.get() {
        let base = CONSOLE.base.load(Ordering::Acquire) as usize;
        if base != 0 {
            uart_tap(msg);
            // SAFETY: kind + base published Release; lock-free by design.
            unsafe {
                backend::write_bytes(base, *kind, msg);
            }
        }
    }
}

/// Persistent-log flush callback. `Some(text)` on the panic path (the panic
/// report, which never enters the kernel log store), `None` before a
/// deliberate reboot or power-off. The hook must bound its own work and must
/// never block on a lock: on the panic path any other CPU may have died
/// holding it.
pub type PersistHook = fn(Option<&[u8]>);

/// Stored as `PersistHook as usize`, like [`FB_HOOK`].
static PERSIST_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Told that the kernel died: Linux's `panic_notifier_list`. Runs on the
/// dying CPU with the others stopped, so it must neither wait for a lock nor
/// allocate. The machine may be gone once it returns.
pub type PanicNotifier = fn();

/// Each stored as `PanicNotifier as usize`; 0 = free.
static PANIC_NOTIFIERS: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];

/// Add a panic notifier; adding one again changes nothing. `false` when the
/// table is full.
pub fn register_panic_notifier(notifier: PanicNotifier) -> bool {
    let new = notifier as usize;
    PANIC_NOTIFIERS.iter().any(|slot| {
        match slot.compare_exchange(0, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => true,
            Err(taken) => taken == new,
        }
    })
}

/// Run the panic notifiers, each once: one that panics itself is not run
/// again. Called by [`panic_sink`] and by the fatal CPU exception handlers,
/// after the report is out.
pub fn run_panic_notifiers() {
    for slot in &PANIC_NOTIFIERS {
        let f = slot.swap(0, Ordering::AcqRel);
        if f != 0 {
            // SAFETY: only `register_panic_notifier` stores non-zero values,
            // each a `PanicNotifier as usize`.
            let f: PanicNotifier = unsafe { core::mem::transmute(f) };
            f();
        }
    }
}

/// Panic-time "stop the other CPUs" callback (`smp_send_stop`), installed by
/// the interrupt layer that can send the NMIs. Returns the (targeted,
/// stopped) CPU sets. Must be lock-free and bounded.
pub type PanicStopHook = fn() -> (narf_lib::cpumask::CpuMask, narf_lib::cpumask::CpuMask);

/// Stored as `PanicStopHook as usize`; 0 = none.
static PANIC_STOP_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the panic-time CPU stop hook (a later call replaces it).
pub fn set_panic_stop_hook(hook: PanicStopHook) {
    PANIC_STOP_HOOK.store(hook as usize, Ordering::Release);
}

/// Run the panic-time CPU stop hook once, if installed, and report CPUs that
/// did not acknowledge — straight to the UART, no lock.
fn run_panic_stop_hook() {
    let h = PANIC_STOP_HOOK.swap(0, Ordering::AcqRel);
    if h == 0 {
        return;
    }
    // SAFETY: stored as `PanicStopHook as usize` in `set_panic_stop_hook`.
    let f: PanicStopHook = unsafe { core::mem::transmute(h) };
    let (targeted, stopped) = f();
    let missing = targeted.and_not(&stopped);
    if !missing.is_empty() {
        let _ = writeln!(
            TrapWriter,
            "panic: CPUs {} did not stop (targeted {})",
            missing.list(),
            targeted.list()
        );
    }
}

/// Install the persistent-log flush hook (one sink; a later call replaces it).
pub fn set_persist_hook(hook: PersistHook) {
    PERSIST_HOOK.store(hook as usize, Ordering::Release);
}

/// Run the persistent-log flush hook, if installed. Lock-free; re-entry (a
/// panic inside the hook) is suppressed by the hook slot being taken first.
pub fn run_persist_hook(msg: Option<&[u8]>) {
    let h = PERSIST_HOOK.swap(0, Ordering::AcqRel);
    if h != 0 {
        // SAFETY: stored as `PersistHook as usize` in `set_persist_hook`.
        let f: PersistHook = unsafe { core::mem::transmute(h) };
        f(msg);
        // A reboot hook that returns may run again on a later transition.
        if msg.is_none() {
            PERSIST_HOOK.store(h, Ordering::Release);
        }
    }
}

/// String emit used by the CPU trap path: the stall watchdog, CPU samples,
/// fatal reports. One call is one record (`TrapWriter` formats a whole
/// `write!` first), and it reaches the UART whole: it takes the console lock
/// ordinary writers hold per message, waiting only while the holder makes
/// progress ([`lock_console_for_trap`]). When this CPU holds the lock (the
/// trap interrupted its own write), the holder is stuck, or the system is
/// panicking, it writes without the lock as before — never a deadlock. The
/// framebuffer hook is not used: it takes its own locks.
pub fn trap_sink(s: &str) {
    // The normal record path waits for the store lock, which the faulting
    // code may hold. Only try it: serial output must still work if the store
    // is busy, while an available store lets dmesg and persistent capture see
    // watchdogs, CPU samples and fatal reports without a serial connection.
    klog::try_record_trap(s);
    let Some(kind) = CONSOLE.kind.get() else {
        return;
    };
    let base = CONSOLE.base.load(Ordering::Acquire) as usize;
    if base == 0 {
        return;
    }
    let held = lock_console_for_trap();
    let mut rest = s.as_bytes();
    while !rest.is_empty() {
        let (chunk, tail) = rest.split_at(rest.len().min(MASKED_CHUNK));
        uart_tap(chunk);
        // SAFETY: kind + base were published Release. Without `held` this
        // is the lock-free fallback, which accepts interleaving over
        // deadlocking.
        unsafe {
            backend::write_bytes(base, *kind, chunk);
        }
        rest = tail;
        if held.is_some() {
            CONSOLE_PROGRESS.fetch_add(1, Ordering::Relaxed);
            if !rest.is_empty() {
                narf_lib::sync::service_masked_work();
            }
        }
    }
}

// ── One record per formatted message ────────────────────────────────
//
// `write!` / `writeln!` reach a `fmt::Write` sink as many `write_str` calls,
// one per literal piece and per argument. Each used to go to the log store
// and the UART on its own, so two CPUs printing at once interleaved
// mid-line, and a trap writer that could not take the store lock for one
// fragment silently lost it — tearing a line and, when the lost fragment
// held the `\n`, running it into the next one. Linux formats a whole printk
// into its record before committing it (`vprintk_store` → `printk_sprint`),
// so readers see whole records. The writers below do the same: `write_fmt`
// renders the message into a staging buffer and hands the sink one string.

/// Bytes one staged message holds — a whole record. A longer message is
/// handed on in record-sized pieces, which the store continues as
/// `LOG_CONT` records exactly as before.
const STAGE_BYTES: usize = klog::RECORD_TEXT_MAX;

/// A message being formatted. Claimed through `busy`, not by CPU identity, so
/// a formatter that is preempted and migrates keeps sole use of it; a
/// writer that finds its CPU's buffer claimed (an interrupt or NMI on top of
/// a formatting task) streams its fragments as before.
struct Stage {
    busy: AtomicBool,
    buf: core::cell::UnsafeCell<[u8; STAGE_BYTES]>,
}

// SAFETY: `buf` is accessed only by the holder of `busy` (claimed with an
// Acquire CAS, released with a Release store), so accesses never overlap.
unsafe impl Sync for Stage {}

static STAGES: [Stage; narf_lib::percpu::MAX_CPUS] = [const {
    Stage {
        busy: AtomicBool::new(false),
        buf: core::cell::UnsafeCell::new([0; STAGE_BYTES]),
    }
}; narf_lib::percpu::MAX_CPUS];

/// `fmt::Write` into a claimed [`Stage`], handing full buffers to `sink`.
struct StageWriter<'a> {
    buf: &'a mut [u8; STAGE_BYTES],
    len: usize,
    sink: fn(&str),
}

impl StageWriter<'_> {
    fn flush(&mut self) {
        if self.len == 0 {
            return;
        }
        // Only whole `&str` pieces cut at char boundaries are copied in.
        if let Ok(text) = core::str::from_utf8(&self.buf[..self.len]) {
            (self.sink)(text);
        }
        self.len = 0;
    }
}

impl fmt::Write for StageWriter<'_> {
    fn write_str(&mut self, mut s: &str) -> fmt::Result {
        while !s.is_empty() {
            let room = STAGE_BYTES - self.len;
            let mut take = s.len().min(room);
            while !s.is_char_boundary(take) {
                take -= 1;
            }
            self.buf[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
            self.len += take;
            s = &s[take..];
            if !s.is_empty() {
                self.flush();
            }
        }
        Ok(())
    }
}

/// `fmt::Write` that forwards every fragment (the nested-writer fallback).
struct Fragments(fn(&str));

impl fmt::Write for Fragments {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        (self.0)(s);
        Ok(())
    }
}

/// Render `args` and hand `sink` the whole message in one call (see the
/// section note above).
fn write_message(args: fmt::Arguments<'_>, sink: fn(&str)) -> fmt::Result {
    if let Some(s) = args.as_str() {
        sink(s);
        return Ok(());
    }
    let cpu = narf_lib::percpu::current_cpu() % narf_lib::percpu::MAX_CPUS;
    let stage = &STAGES[cpu];
    if stage
        .busy
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return fmt::write(&mut Fragments(sink), args);
    }
    // SAFETY: the CAS above made this writer the stage's only user until
    // the Release store below.
    let buf = unsafe { &mut *stage.buf.get() };
    let mut w = StageWriter { buf, len: 0, sink };
    let r = fmt::write(&mut w, args);
    w.flush();
    stage.busy.store(false, Ordering::Release);
    r
}

fn write_str_at<const LEVEL: u32>(s: &str) {
    write_str_level(LEVEL, s);
}

/// Nonblocking `fmt::Write` adapter for the trap printer. Each `write!` /
/// `writeln!` is one [`trap_sink`] call, so it reaches the log store as one
/// record.
pub struct TrapWriter;

impl fmt::Debug for TrapWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrapWriter").finish()
    }
}

impl fmt::Write for TrapWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        trap_sink(s);
        Ok(())
    }

    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> fmt::Result {
        write_message(args, trap_sink)
    }
}

/// Formatter adapter for `write!` / `writeln!`.
pub struct Writer;

impl fmt::Debug for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer").finish()
    }
}

/// Formatter adapter for [`write_str_console_only`]: physical console only,
/// never the kernel log store. For debug streams such as `syscall-trace`.
pub struct ConsoleOnlyWriter;

impl fmt::Debug for ConsoleOnlyWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsoleOnlyWriter").finish()
    }
}

impl fmt::Write for ConsoleOnlyWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str_console_only(s);
        Ok(())
    }

    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> fmt::Result {
        write_message(args, write_str_console_only)
    }
}

/// Formatter adapter for an explicitly prioritised kernel message.
pub struct PriorityWriter<const LEVEL: u32>;

impl<const LEVEL: u32> fmt::Debug for PriorityWriter<LEVEL> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PriorityWriter")
            .field("level", &LEVEL)
            .finish()
    }
}

impl<const LEVEL: u32> fmt::Write for PriorityWriter<LEVEL> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str_level(LEVEL, s);
        Ok(())
    }

    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> fmt::Result {
        write_message(args, write_str_at::<LEVEL>)
    }
}

impl fmt::Write for Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str(s);
        Ok(())
    }

    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> fmt::Result {
        write_message(args, write_str)
    }
}

/// Kernel log macro. Minimal Stage 1 form — no levels, no structured
/// records yet. Those land when `tracing/` is online (Wave 4).
#[macro_export]
macro_rules! klog {
    ($($arg:tt)*) => {
        {
            use core::fmt::Write as _;
            let _ = writeln!($crate::Writer, $($arg)*);
        }
    };
}

mod pl011_divisor_tests {
    use super::pl011_baud_divisors;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_pl011_baud_divisors() -> TestResult {
        // QEMU virt's 24 MHz UARTCLK: the pair the backend always
        // programmed for 115200.
        if pl011_baud_divisors(24_000_000, 115_200) != Some((13, 1)) {
            return TestResult::Fail("24 MHz divisors for 115200");
        }
        // A 9.216 MHz fixed clock divides exactly.
        if pl011_baud_divisors(9_216_000, 115_200) != Some((5, 0)) {
            return TestResult::Fail("9.216 MHz divisors for 115200");
        }
        // Rounding carries into FBRD, not truncation.
        if pl011_baud_divisors(54_000_000, 115_200) != Some((29, 19)) {
            return TestResult::Fail("54 MHz divisors for 115200");
        }
        if pl011_baud_divisors(0, 115_200).is_some()
            || pl011_baud_divisors(24_000_000, 0).is_some()
            || pl011_baud_divisors(1_000_000, 115_200).is_some()
        {
            return TestResult::Fail("unusable clock/baud must refuse");
        }
        TestResult::Pass
    }
    kernel_test_in!("console", smoke_pl011_baud_divisors);
}
