// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! i8042 PS/2 keyboard driver (x86_64).
//!
//! Surface:
//!
//!   * `port 0x60` — data (read scancode, write commands to the
//!     keyboard or the controller depending on prior 0x64 byte).
//!   * `port 0x64` — status (read) / command (write).
//!   * `IRQ 1`     — keyboard event.
//!
//! Initialisation sequence (per Intel 8042AH controller datasheet
//! + IBM PS/2 Hardware Interface Technical Reference §7):
//!   1. Disable kbd + AUX channels (so spurious data doesn't race init).
//!   2. Flush output buffer.
//!   3. Read controller config byte — clear translation and disable
//!      IRQs while we're configuring.
//!   4. Self-test the controller (cmd 0xAA → expect 0x55).
//!   5. Enable kbd channel + IRQ 1, with translation on: the controller
//!      turns the keyboard's set 2 into the set 1 `decode` reads.
//!   6. Reset keyboard (data 0xFF → expect 0xFA + 0xAA), which leaves it
//!      in its default set 2, and enable scanning (data 0xF4 → 0xFA).
//!
//! The IRQ handler is the simple part: read 0x60, decode, push.
//!
//! Scancode-set-1 lookup. The controller delivers three byte shapes:
//!   * Single byte: top bit = release (0x80), low bits = make code.
//!   * Two-byte extended: 0xE0 prefix + make/release.
//!   * The Pause key's six-byte 0xE1 sequence (see `process_byte`).
//!
//! The driver tracks a small bit of state across IRQs (the "expecting
//! the second byte of an E0 escape" flag) and a bitset of currently
//! pressed modifier keys to stamp on every event.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

// Not claimed: the kernel reserves the ports of the keyboard controller for
// this driver (`keyboard` in `narf_memory::ioport`), as Linux does.
use narf_arch::x86_64::io_port::{inb, outb};
use narf_input::{
    evdev::{
        dispatch_key_with_scan_to_node, key, led, msc, DeviceCaps, DeviceId, DeviceNode, Keymap,
        ROUTER,
    },
    push_key, KeyCode,
};

extern crate alloc;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;

use crate::i8042_pm;
use narf_power::device_pm::{DevicePmError, DevicePmOps};

/// PS/2 keyboard reply bytes (post-command).
const KBD_ACK: u8 = 0xFA;
const KBD_BAT_OK: u8 = 0xAA;

/// PS/2 Set LEDs command byte (host → keyboard).
const KBD_SET_LEDS: u8 = 0xED;
/// `ATKBD_CMD_SETREP`: the delay and the rate at which it repeats a held key.
const KBD_SET_RATE: u8 = 0xF3;
/// PS/2 RESEND response (keyboard → host): retransmit the last byte.
const KBD_RESEND: u8 = 0xFE;

/// I/O ports.
pub const PS2_DATA: u16 = 0x60;
pub const PS2_STATUS: u16 = 0x64;
pub const PS2_CMD: u16 = 0x64;

/// Controller-status bits (read from port 0x64).
const STATUS_OUTPUT_FULL: u8 = 1 << 0;
const STATUS_INPUT_FULL: u8 = 1 << 1;
/// The output-buffer byte came from the AUX (mouse) port (Linux
/// `I8042_STR_AUXDATA`).
pub(crate) const STATUS_AUX_DATA: u8 = 1 << 5;
/// Bytes one [`poll`] call drains at most, so a controller that keeps
/// reporting data cannot hold the caller. Matches [`flush_output`].
const POLL_BURST: usize = 32;

/// Controller commands (write to port 0x64).
const CMD_DISABLE_KBD: u8 = 0xAD;
const CMD_DISABLE_AUX: u8 = 0xA7;
const CMD_ENABLE_KBD: u8 = 0xAE;
const CMD_READ_CONFIG: u8 = 0x20;
const CMD_WRITE_CONFIG: u8 = 0x60;
const CMD_SELF_TEST: u8 = 0xAA;

/// Config-byte bits.
const CONF_KBD_IRQ: u8 = 1 << 0;
const CONF_AUX_IRQ: u8 = 1 << 1;
const CONF_KBD_DISABLE: u8 = 1 << 4;
const CONF_KBD_TRANSLATE: u8 = 1 << 6;

/// Driver state. Only one i8042 controller per system — global static.
/// Modifier tracking lives in `narf_input` (shared across all keyboard
/// producers); we only keep the E0-prefix latch and the E1 (Pause)
/// sequence matcher here.
#[derive(Debug)]
pub struct State {
    /// True after the next byte should be interpreted as the second
    /// half of an E0 escape sequence.
    extended: AtomicBool,
    /// Stage of the 0xE1 (Pause) sequence matcher; one of the
    /// `E1_*` constants below. `E1_IDLE` = no partial sequence.
    e1_stage: AtomicU8,
    initialized: AtomicBool,
}

impl State {
    pub const fn new() -> Self {
        Self {
            extended: AtomicBool::new(false),
            e1_stage: AtomicU8::new(E1_IDLE),
            initialized: AtomicBool::new(false),
        }
    }
}

/// Stages of the 0xE1 (Pause key) sequence matcher; see
/// `process_byte`. The set-1 Pause frame is `E1 1D 45 E1 9D C5`.
const E1_IDLE: u8 = 0;
/// Saw `E1`, expect `0x1D` (make half of the frame).
const E1_GOT_PREFIX: u8 = 1;
/// Saw `E1 1D`, expect `0x45` — completes the press.
const E1_GOT_MAKE_1D: u8 = 2;
/// Press emitted, expect the closing frame's `E1`.
const E1_GOT_PRESS: u8 = 3;
/// Saw the closing `E1`, expect `0x9D`.
const E1_GOT_PREFIX2: u8 = 4;
/// Saw `E1 9D`, expect `0xC5` — completes the release.
const E1_GOT_REL_9D: u8 = 5;

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

/// Singleton driver state.
pub static STATE: State = State::new();

/// Evdev `DeviceNode` for the i8042 keyboard. Registered in `init()`.
static KBD_EVDEV_NODE: narf_lib::sync::SharedRegistryLock<Option<Arc<DeviceNode>>> =
    narf_lib::sync::SharedRegistryLock::new(None);

/// Evdev id of the registered keyboard node, if any. `init()`
/// used to discard it (`let (_dev_id, node)`), so no production
/// path could ever unregister the keyboard — the re-probe hook
/// (issue #771) needs it.
static KBD_EVDEV_ID: narf_lib::sync::IrqSafeSpinLock<Option<DeviceId>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Cached raw pointer to the DeviceNode for lock-free IRQ access.
/// Written once in `init()` after Arc is stored; read-only thereafter.
/// SAFETY: Arc kept alive by KBD_EVDEV_NODE + ROUTER for device lifetime.
static KBD_NODE_PTR: core::sync::atomic::AtomicPtr<DeviceNode> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Errors from `init`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InitError {
    SelfTestFailed,
    KeyboardResetFailed,
    Timeout,
}

/// Controller config-byte wait. The controller-side commands (read
/// config, self-test, enable channel) respond in microseconds on
/// real silicon — 5 ms is generous.
const CONFIG_WAIT_MS: u64 = 5;
/// Keyboard-side reply wait. Reset/set-scancode/enable-scanning each
/// flow through the EC's PS/2 emulation on modern laptops, which
/// adds milliseconds to tens of milliseconds of delay (vs. nanoseconds
/// on QEMU). Pre-fix this was 2000 iterations of `inb 0x64` ≈ ~50 µs,
/// which silently lost every reply on Phoenix HawkPoint1 / Renoir,
/// so ENABLE_SCANNING was never acknowledged and the keyboard
/// channel never started emitting scancodes. 100 ms covers the
/// EC's worst-case ACK; the BAT byte after reset gets 500 ms per
/// IBM PS/2 §7 ("up to 500 ms").
const KBD_REPLY_MS: u64 = 100;
const KBD_BAT_MS: u64 = 500;

/// Wall-time TSC deadline `ms` from now.
///
/// `ns_to_cycles` is the calibrated fixed-point scale, so this no longer
/// needs the old "cycles_per_ns returned 0" fallback: the conversion
/// floors at a 1 GHz-equivalent mult before calibration rather than
/// collapsing to zero, so the wait is always measurable.
fn deadline_cycles(ms: u64) -> u64 {
    narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(ms.saturating_mul(1_000_000)))
}

/// Block until the controller's input buffer is empty OR the
/// wall-clock deadline passes. Returns `Ok` on cleared buffer.
fn wait_input_clear_ms(ms: u64) -> Result<(), InitError> {
    let deadline = deadline_cycles(ms);
    while narf_time::now_cycles() < deadline {
        // SAFETY: I/O port read at CPL=0 is always defined; 0x64 is
        // the i8042 status register.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        if unsafe { inb(PS2_STATUS) } & STATUS_INPUT_FULL == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(InitError::Timeout)
}

/// Block until the controller's output buffer has data OR the
/// wall-clock deadline passes; returns the byte on success.
fn wait_output_byte_ms(ms: u64) -> Option<u8> {
    let deadline = deadline_cycles(ms);
    while narf_time::now_cycles() < deadline {
        // SAFETY: status read.
        if unsafe { inb(PS2_STATUS) } & STATUS_OUTPUT_FULL != 0 {
            // SAFETY: data port read.
            return Some(unsafe { inb(PS2_DATA) });
        }
        core::hint::spin_loop();
    }
    None
}

fn flush_output() {
    for _ in 0..32 {
        // SAFETY: status read.
        if unsafe { inb(PS2_STATUS) } & STATUS_OUTPUT_FULL == 0 {
            return;
        }
        // SAFETY: read + discard.
        let _ = unsafe { inb(PS2_DATA) };
    }
}

/// Re-enable the keyboard channel after the controller is known good:
/// enable the channel, restore the IRQ + translation config byte,
/// reset the keyboard (which leaves it in set 2), enable scanning.
/// Returns whether the keyboard is genuinely scanning — the same
/// `scanning_ok` signal `init()` reports via `I8042_KBD_SCANNING_OK`
/// (a controller that passes self-test with no keyboard behind the
/// channel is `Ok(false)`, not an error). A timeout in the
/// controller-side config exchange is an `Err`, matching `init()`.
///
/// Shared verbatim by `init()` (steps 5-6) and `resume()` (#770):
/// resume re-runs exactly this bring-up instead of a second,
/// drift-prone copy of the sequence.
///
/// Exclusive-access contract (same as `init()`): no other agent
/// may be driving the 8042 ports concurrently. `resume()` runs
/// under the device-PM fan-out contract (boot CPU, other CPUs
/// quiesced); `init()` runs BSP-only at boot.
fn enable_keyboard_channel() -> Result<bool, InitError> {
    // 5. Re-enable the keyboard channel + arm IRQ 1.
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: `out` to cmd port `0x64`; CPL0 + exclusive-ownership
    // contract; input buffer cleared by the wait above.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_ENABLE_KBD);
    }
    // Re-read config (self-test may have reset it on some chips), set IRQ.
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: `out` to cmd port `0x64`; CPL0 + exclusive-ownership
    // contract; input buffer cleared by the wait above.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_READ_CONFIG);
    }
    let mut conf2 = wait_output_byte_ms(CONFIG_WAIT_MS).ok_or(InitError::Timeout)?;
    conf2 |= CONF_KBD_IRQ;
    conf2 &= !CONF_KBD_DISABLE;
    // ENABLE first-port translation. The i8042 controller then
    // translates the keyboard's set 2 into set 1, which is what our
    // decode() path expects (Set 1 make codes 1..=83 == Linux evdev
    // codes 1..=83). Without it we'd see e.g. set-2 'A' = 0x1C
    // reaching `from_evdev(28)` = Enter.
    //
    // The keyboard must then stay in set 2, so no scancode-set command
    // is sent (Linux `atkbd_select_set`: "if (atkbd->translated) return
    // 2"). Selecting set 1 as well translated it twice wherever the
    // keyboard honoured the command, QEMU's among them: Enter arrived as
    // 'A'. Renoir's EC ignores the command, which hid that.
    conf2 |= CONF_KBD_TRANSLATE;
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: `out` to cmd port `0x64`; CPL0 + exclusive-ownership
    // contract; input buffer cleared by the wait above.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_WRITE_CONFIG);
    }
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: `out` to data port `0x60` delivering `conf2` for the
    // WRITE_CONFIG command above; CPL0 + exclusive ownership; input
    // buffer cleared by the wait.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_DATA, conf2);
    }

    // 6. Keyboard reset (back to its default set 2) / enable scanning. On
    //    real silicon this is where the AMD Phoenix / Renoir EC's
    //    PS/2 emulation latency matters: each ACK can take tens of
    //    ms; the BAT byte after reset, up to 500 ms (IBM PS/2 §7).
    //    Verify each step. ENABLE_SCANNING (0xF4) is the load-
    //    bearing one — if its ACK doesn't arrive, the keyboard
    //    channel never starts emitting scancodes regardless of
    //    how IRQ1 is routed.
    //
    //    Controller-side init (steps 1-5) succeeding while the
    //    keyboard channel fails is a normal outcome: USB-only or
    //    virtio-input-only systems present an 8042 controller
    //    that passes self-test but has no actual PS/2 keyboard
    //    behind the kbd channel. We surface that distinction via
    //    `I8042_KBD_SCANNING_OK`: controller-init returns Ok
    //    either way (so the IRQ wiring is still installed for
    //    hot-plug cases), but `scanning` reflects whether the
    //    keyboard is genuinely live.
    let mut scanning_ok = true;
    let _ = wait_input_clear_ms(KBD_REPLY_MS);
    // SAFETY: data port write.
    unsafe {
        outb(PS2_DATA, 0xFF);
    }
    // Reset reply: ACK then BAT, or BAT alone on some keyboards.
    // The first byte arrives within ~100 ms; the second (BAT after
    // ACK) can take up to 500 ms.
    match wait_output_byte_ms(KBD_REPLY_MS) {
        Some(KBD_ACK) => match wait_output_byte_ms(KBD_BAT_MS) {
            Some(KBD_BAT_OK) => {}
            _ => scanning_ok = false,
        },
        Some(KBD_BAT_OK) => {} // reset complete in one byte
        _ => scanning_ok = false,
    }

    if scanning_ok {
        // `atkbd_reset_state`: the reset made it slower than the rate that the
        // input core says. A keyboard without the command keeps its own.
        let rate = LED_TX.lock().rate;
        let _ = keyboard_takes(KBD_SET_RATE) && keyboard_takes(rate);
        // Enable scanning: 0xF4, ACK required. THIS is the bit
        // that flips the keyboard from "reset complete, idle"
        // to "actively sending scancodes."
        let _ = wait_input_clear_ms(KBD_REPLY_MS);
        // SAFETY: `out` to data port `0x60` (keyboard ENABLE_SCANNING
        // command 0xF4); CPL0 + exclusive ownership; input buffer
        // cleared by the wait above.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            outb(PS2_DATA, 0xF4);
        }
        if wait_output_byte_ms(KBD_REPLY_MS) != Some(KBD_ACK) {
            scanning_ok = false;
        }
    }

    narf_input::I8042_KBD_SCANNING_OK.store(scanning_ok, Ordering::Release);
    Ok(scanning_ok)
}

/// Send `byte` to the keyboard while nobody else reads the port, and say whether it
/// answers with an ACK.
fn keyboard_takes(byte: u8) -> bool {
    let _ = wait_input_clear_ms(KBD_REPLY_MS);
    // SAFETY: 0x60 is the i8042 data port, which the callers own while they bring
    // the keyboard up. The input buffer was cleared by the wait above.
    unsafe { outb(PS2_DATA, byte) };
    wait_output_byte_ms(KBD_REPLY_MS) == Some(KBD_ACK)
}

/// Initialise the controller and the keyboard. Returns `Ok` once the
/// keyboard is enabled + scanning. Idempotent.
///
/// # Safety
/// Caller must ensure no other agent is concurrently driving the
/// 8042 ports (BSP-only at boot time satisfies this).
pub unsafe fn init() -> Result<(), InitError> {
    if STATE.initialized.load(Ordering::Acquire) {
        return Ok(());
    }

    // 1. Disable channels so init bytes don't race with stray scancodes.
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: 0x64 is the cmd port.
    unsafe {
        outb(PS2_CMD, CMD_DISABLE_KBD);
    }
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: `out` to cmd port `0x64`; CPL0 + the fn's `# Safety`
    // contract gives us exclusive ownership of the 8042 ports, and
    // the input buffer was just drained.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_DISABLE_AUX);
    }

    // 2. Drain anything pending.
    flush_output();

    // 3. Read the config byte, clear translate + IRQs while we configure.
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: `out` to cmd port `0x64`; CPL0 + exclusive-ownership
    // contract; input buffer cleared by the wait above.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_READ_CONFIG);
    }
    let mut conf = wait_output_byte_ms(CONFIG_WAIT_MS).ok_or(InitError::Timeout)?;
    conf &= !(CONF_KBD_TRANSLATE | CONF_KBD_IRQ | CONF_AUX_IRQ);
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: `out` to cmd port `0x64`; CPL0 + exclusive-ownership
    // contract; input buffer cleared by the wait above.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_WRITE_CONFIG);
    }
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: `out` to data port `0x60` delivering the config byte
    // for the WRITE_CONFIG command issued above; CPL0 + exclusive
    // ownership; input buffer cleared by the wait.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_DATA, conf);
    }

    // 4. Self-test.
    wait_input_clear_ms(CONFIG_WAIT_MS)?;
    // SAFETY: `out` to cmd port `0x64`; CPL0 + exclusive-ownership
    // contract; input buffer cleared by the wait above.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_SELF_TEST);
    }
    let st = wait_output_byte_ms(CONFIG_WAIT_MS).ok_or(InitError::Timeout)?;
    if st != 0x55 {
        return Err(InitError::SelfTestFailed);
    }

    // 5-6. Re-enable the keyboard channel + reset the keyboard.
    // Shared with `resume()`; see `enable_keyboard_channel`.
    enable_keyboard_channel()?;
    STATE.initialized.store(true, Ordering::Release);

    // Register the i8042 keyboard as an evdev device.
    let mut caps = DeviceCaps::new();
    caps.set_identity(
        "AT Translated Set 2 keyboard",
        "isa0060/serio0/input0",
        "",
        narf_input::evdev::InputId::new(narf_input::evdev::bus::I8042, 0x0001, 0x0001, 0),
    );
    // Every key the scancode table maps; EVIOCSKEYCODE can move them.
    caps.set_keymap(default_keymap());
    // Lock LEDs: this keyboard answers the PS/2 Set-LEDs command;
    // LED state changes on the node are driven to `on_led_state`.
    caps.add_led(led::LED_NUML);
    caps.add_led(led::LED_CAPSL);
    caps.add_led(led::LED_SCROLLL);
    // Autorepeat (EV_REP): the keyboard's own, Linux defaults 250/33ms.
    caps.add_hardware_rep();
    // Raw scancodes (EV_MSC MSC_SCAN) precede each EV_KEY.
    caps.add_msc(msc::MSC_SCAN);
    let (dev_id, node_arc) = ROUTER.register_device(caps);
    node_arc.set_led_sink(on_led_state);
    // `enable_keyboard_channel` set the rate that the node starts with.
    node_arc.set_rep_sink(on_rep);
    KBD_NODE_PTR.store(Arc::as_ptr(&node_arc) as *mut DeviceNode, Ordering::Release);
    *KBD_EVDEV_NODE.lock() = Some(node_arc);
    *KBD_EVDEV_ID.lock() = Some(dev_id);

    Ok(())
}

// ── Device power management (#770) ─────────────────────────────
//
// The i8042 controller is pure sync port I/O, so unlike I2C-HID
// it registers with the synchronous `device_pm` fan-out
// directly. Registration happens in `register_i8042_initcalls`
// (lib.rs) once keyboard init succeeds; the mouse channel is
// covered by the same "i8042" entry because both channels share
// the one controller.
//
// Suspend: where the firmware takes over (S3, S4), disable both
// channels + drain the output buffer, mirrors `init()` steps 1-2. In
// suspend-to-idle the keyboard's stays on, so that a key can wake the
// system ([`crate::i8042_pm`]), and the mouse's if it may wake it too.
// Resume: drop stale decode state (a partial scancode frame can
// never complete — the keyboard is reset below), park any
// in-flight LED exchange (its ACK will never arrive post-reset),
// then re-run the channel bring-up `init()` used: keyboard
// channel re-enable (enable + config + reset + scanning) and the
// mouse channel re-enable. IRQ routing is NOT
// redone here: the platform resume path restores IRQ masks /
// IOAPIC routing. In suspend-to-idle the interrupts are back before
// the resume runs (`narf_interrupts::wake::resume_device_irqs`).
// The evdev nodes are NOT re-registered: they survive suspend.
//
// The handlers run under the device-PM contract (boot CPU, other
// CPUs quiesced, interrupts gated), which supplies the exclusive
// port ownership `init()` requires from its caller.

/// `i8042_pm_suspend`: hand the controller to the firmware, if that takes over,
/// and arm the interrupt of each port that may wake the system.
pub(crate) fn pm_suspend() -> Result<(), DevicePmError> {
    if !STATE.initialized.load(Ordering::Acquire) && !crate::i8042_mouse::is_initialized() {
        return Ok(());
    }
    i8042_pm::set_suspended();
    // The release of a key that is down now may never come.
    ROUTER.release_keys();
    i8042_pm::KBD.arm_wake();
    i8042_pm::AUX.arm_wake();
    if !narf_power::suspend::pm_suspend_no_platform() {
        suspend_channels();
    } else if !i8042_pm::AUX.wake_armed() {
        // The controller holds one byte for both ports. One of the mouse's
        // that nobody fetches would keep every key from arriving. LINUX-GAP:
        // Linux leaves the port on.
        disable_aux_channel();
    }
    Ok(())
}

/// `i8042_pm_resume_noirq`: take the byte that woke the system. The interrupt
/// that brought it ran no handler, and an edge line does not come again.
pub(crate) fn pm_resume_noirq() {
    if narf_power::suspend::pm_suspend_no_platform()
        && (STATE.initialized.load(Ordering::Acquire) || crate::i8042_mouse::is_initialized())
    {
        let _port = PORT_LOCK.lock();
        i8042_pm::drop_bytes_locked();
    }
}

/// `i8042_pm_resume` and the ports' `serio_resume`: re-scan + re-enable both
/// channels.
pub(crate) fn pm_resume() -> Result<(), DevicePmError> {
    // Disarm first, as Linux `i8042_pm_resume` disables the wake
    // IRQs before the controller resume — including on the
    // early-return path below, so a keyboard bring-up failure
    // cannot leave a wake depth armed (issue #2840).
    i8042_pm::KBD.disarm_wake();
    i8042_pm::AUX.disarm_wake();
    i8042_pm::set_resuming();
    let result = resume_channels();
    i8042_pm::set_active();
    // A byte that came while the resume had the port raised its interrupt in
    // vain, and none follows while it is still there, for either port.
    if STATE.initialized.load(Ordering::Acquire) || crate::i8042_mouse::is_initialized() {
        poll();
    }
    result
}

/// The part of [`pm_resume`] that talks to the devices. The interrupt handlers
/// leave the ports alone meanwhile.
fn resume_channels() -> Result<(), DevicePmError> {
    resume_decode_state();
    if STATE.initialized.load(Ordering::Acquire) || crate::i8042_mouse::is_initialized() {
        // `i8042_controller_check`: a byte from before would pass for the answer
        // to the first command.
        flush_output();
    }
    if STATE.initialized.load(Ordering::Acquire) {
        if enable_keyboard_channel().is_err() {
            return Err(DevicePmError::DriverError);
        }
        redrive_desired_leds();
    }
    crate::i8042_mouse::resume();
    Ok(())
}

/// `i8042_pm_ops`.
#[derive(Debug)]
struct I8042Pm;

impl DevicePmOps for I8042Pm {
    fn domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }
    fn suspend(&self) -> Result<(), DevicePmError> {
        pm_suspend()
    }
    fn resume_noirq(&self) -> Result<(), DevicePmError> {
        pm_resume_noirq();
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        pm_resume()
    }
}

/// The keyboard reset cleared its LED state; re-drive the desired
/// bitmap if any LED is lit (the keyboard now shows all-off
/// regardless of what was sent before). Linux
/// `atkbd_reconnect` → `atkbd_set_leds`.
fn redrive_desired_leds() {
    let desired = LED_TX.lock().desired;
    if desired != 0 {
        on_led_state(desired);
    }
}

/// Test hook: the port-free half of an initialised `pm_resume`
/// (decode-state reset + LED re-drive) without the channel
/// bring-up, so the re-drive is testable whatever
/// `STATE.initialized` an earlier fixture left behind.
#[doc(hidden)]
pub fn __pm_resume_leds_for_test() {
    resume_decode_state();
    redrive_desired_leds();
}

/// Disable both PS/2 channels + drain the output buffer. Best
/// effort — a wedged controller must not fail suspend.
fn suspend_channels() {
    let _ = wait_input_clear_ms(CONFIG_WAIT_MS);
    // SAFETY: 0x64 is the cmd port; the device-PM contract gives
    // this handler exclusive ownership of the 8042 ports.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe {
        outb(PS2_CMD, CMD_DISABLE_KBD);
    }
    disable_aux_channel();
}

/// The AUX half of [`suspend_channels`].
fn disable_aux_channel() {
    let _ = wait_input_clear_ms(CONFIG_WAIT_MS);
    // SAFETY: as in `suspend_channels`.
    unsafe {
        outb(PS2_CMD, CMD_DISABLE_AUX);
    }
    flush_output();
}

/// Reset the port-free decode state resume invalidates: the E0
/// latch + E1 (Pause) matcher (a partial frame can never
/// complete once the keyboard is reset), and park any in-flight
/// LED exchange at Idle — its ACK will never arrive, and leaving
/// the phase at AwaitCmdAck/AwaitDataAck would block every later
/// LED update. The desired bitmap is preserved so resume can
/// re-drive it (see `pm_resume`).
fn resume_decode_state() {
    STATE.extended.store(false, Ordering::Release);
    STATE.e1_stage.store(E1_IDLE, Ordering::Release);
    let mut tx = LED_TX.lock();
    tx.phase = LedPhase::Idle;
    tx.retries = 0;
    // `enable_keyboard_channel` sets the rate, `redrive_desired_leds` the LEDs.
    tx.leds_due = false;
    tx.rate_due = false;
}

/// Register the "i8042" suspend/resume hooks with the device-PM
/// registry. Called once from `register_i8042_initcalls` after
/// keyboard init succeeds; idempotent on the name.
pub fn register_device_pm() {
    narf_power::device_pm::register_device_pm_ops("i8042", TcbArc::new(I8042Pm));
}

/// Return the evdev `DeviceNode` for the i8042 keyboard if registered.
pub fn kbd_evdev_node() -> Option<Arc<DeviceNode>> {
    KBD_EVDEV_NODE.lock().clone()
}

/// Unregister the stale keyboard node (if any) and clear the
/// probe state, so a fresh `init()` re-probes the controller.
/// Shared by `reprobe()` and the test hook below — this is the
/// half of re-probe that does not touch the I/O ports.
fn drop_stale_registration() {
    // Unpublish the node, then wait for a handler that may still use it.
    KBD_NODE_PTR.swap(core::ptr::null_mut(), Ordering::SeqCst);
    synchronize_port_irqs();
    let id = KBD_EVDEV_ID.lock().take();
    if let Some(id) = id {
        ROUTER.unregister_device(id);
    }
    *KBD_EVDEV_NODE.lock() = None;
    // A power-cycled keyboard forgets its LED state and any
    // half-decoded escape sequence; the fresh probe starts clean.
    *LED_TX.lock() = LedTx::new();
    STATE.extended.store(false, Ordering::Release);
    STATE.e1_stage.store(E1_IDLE, Ordering::Release);
    STATE.initialized.store(false, Ordering::Release);
}

/// Re-probe the PS/2 keyboard channel after boot (issue #771).
/// The boot probe runs once and never revisits the ports; a
/// keyboard power-cycled by the EC (or a docked/undocked one)
/// stays dead until this runs. Unregisters the stale evdev node
/// first — the device is gone, so its node must go with it
/// (router + sysfs, via the router's `Removed` hook) — then
/// re-runs the full `init()` probe, which registers a fresh node
/// on success. A failed probe leaves no node behind and leaves
/// `initialized` clear, so a later re-probe can retry.
///
/// # Safety
/// Same contract as `init()`: the caller must ensure no other
/// agent is concurrently driving the 8042 ports, and must call
/// from task context, never IRQ context. Note IRQ 1 is already
/// routed (unlike at boot): a scancode arriving mid-probe may be
/// consumed by a probe wait — treated as a missing ACK, which
/// fails that probe step but still registers a node — or decoded
/// normally by the IRQ handler. Either way no key is duplicated.
///
/// Held-modifier and decoder state are cleared before the
/// re-probe: a key held across the power-cycle may never deliver
/// its release, and a half-consumed E0/E1 sequence from the old
/// device must not prefix the new device's first scancode.
pub unsafe fn reprobe() -> Result<(), InitError> {
    clear_decoder_state();
    drop_stale_registration();
    // SAFETY: same exclusive-port-ownership contract as `init`;
    // the caller upholds it.
    unsafe { init() }
}

/// Clear held-modifier + E0/E1 decoder state (see `reprobe`).
fn clear_decoder_state() {
    STATE.extended.store(false, Ordering::Release);
    STATE.e1_stage.store(E1_IDLE, Ordering::Release);
    narf_input::reset_modifiers();
}

/// Test hook: run the decoder-state clear `reprobe()` performs,
/// without touching the I/O ports.
#[doc(hidden)]
pub fn __clear_decoder_state_for_test() {
    clear_decoder_state();
}

/// Test hook: seed a keyboard registration the way `init()` does,
/// so fixtures can exercise the re-probe bookkeeping without
/// touching the I/O ports.
#[doc(hidden)]
pub fn __seed_kbd_registration_for_test(id: DeviceId, node: Arc<DeviceNode>) {
    KBD_NODE_PTR.store(Arc::as_ptr(&node) as *mut DeviceNode, Ordering::Release);
    *KBD_EVDEV_NODE.lock() = Some(node);
    *KBD_EVDEV_ID.lock() = Some(id);
}

/// Test hook: run exactly the unregister half of `reprobe()`.
#[doc(hidden)]
pub fn __drop_stale_kbd_registration_for_test() {
    drop_stale_registration();
}

// ── Keyboard LEDs and repeat rate (PS/2 commands 0xED and 0xF3) ──
//
// The input core owns LED *state* (`DeviceNode::leds`); this driver
// owns getting it onto the wire. The keyboard protocol (IBM PS/2
// Hardware Interface Technical Reference, keyboard commands — the
// same sequence Linux's `atkbd_set_leds` issues) is:
//
//   host → 0xED            keyboard → 0xFA (ACK)
//   host → LED data byte   keyboard → 0xFA (ACK)
//
// The data byte is bit0=Scroll Lock, bit1=Num Lock, bit2=Caps Lock,
// bits 3..=7 zero — a DIFFERENT bit order from the core bitmap
// (Linux EV_LED codes: Num=0, Caps=1, Scroll=2); `ps2_led_byte`
// converts explicitly. A keyboard may answer 0xFE (RESEND) instead
// of ACK to request retransmission of the byte just sent.
//
// The repeat rate (`atkbd_set_repeat_rate`) goes the same way: 0xF3,
// then bits 0..=4 for the period and bits 5 and 6 for the delay. One
// command is on its way at a time, and `start_next` sends what waits.
//
// The exchange is receive-driven, never polled: `on_led_state` (the
// core's LED sink, callable from IRQ or task context) records
// intent and writes only the first command byte; each following
// byte is written from the receive path when the response arrives
// (`led_route_byte`, first step of `on_irq1` /
// `feed_bytes_for_test`). No context spin-waits for an ACK, and a
// wedged exchange (dead keyboard) aborts on the next received byte
// and self-heals on the next LED state change.

/// Retransmission budget per byte before the exchange aborts.
const LED_RESEND_MAX: u8 = 3;

/// Convert the input core's LED bitmap (Linux `EV_LED` code order:
/// bit0 Num, bit1 Caps, bit2 Scroll) to the PS/2 Set-LEDs data byte
/// (bit0 Scroll, bit1 Num, bit2 Caps; all other bits zero — LEDs
/// with no PS/2 representation, e.g. Compose/Kana, are masked out).
pub fn ps2_led_byte(leds: u16) -> u8 {
    let mut b = 0u8;
    if leds & (1 << led::LED_SCROLLL) != 0 {
        b |= 1 << 0;
    }
    if leds & (1 << led::LED_NUML) != 0 {
        b |= 1 << 1;
    }
    if leds & (1 << led::LED_CAPSL) != 0 {
        b |= 1 << 2;
    }
    b
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum LedPhase {
    Idle,
    /// The command sent; waiting for its ACK.
    AwaitCmdAck,
    /// Data byte sent; waiting for its ACK.
    AwaitDataAck,
}

#[derive(Debug)]
struct LedTx {
    phase: LedPhase,
    /// What is in flight, `KBD_SET_LEDS` or `KBD_SET_RATE`, and its data byte.
    command: u8,
    data: u8,
    /// Latest bitmap requested by the core; if it moved while an
    /// exchange was in flight, a follow-up exchange starts when the
    /// current one completes.
    desired: u16,
    /// `desired` is to be sent.
    leds_due: bool,
    /// The data byte of the latest rate. 0 is what the input core starts with, 250
    /// and 33 ms.
    rate: u8,
    rate_due: bool,
    /// RESEND retransmissions of the current byte.
    retries: u8,
}

impl LedTx {
    const fn new() -> Self {
        Self {
            phase: LedPhase::Idle,
            command: KBD_SET_LEDS,
            data: 0,
            desired: 0,
            leds_due: false,
            rate: 0,
            rate_due: false,
            retries: 0,
        }
    }

    /// Start the exchange that waits, if there is one.
    fn start_next(&mut self) {
        self.retries = 0;
        self.command = if self.leds_due {
            KBD_SET_LEDS
        } else if self.rate_due {
            KBD_SET_RATE
        } else {
            self.phase = LedPhase::Idle;
            return;
        };
        self.phase = LedPhase::AwaitCmdAck;
        led_write_byte(self.command);
    }
}

static LED_TX: narf_lib::sync::IrqSafeSpinLock<LedTx> =
    narf_lib::sync::IrqSafeSpinLock::new(LedTx::new());

/// Every byte written to the keyboard for these exchanges, in
/// order. Production value: a bounded trace (recording stops at the
/// cap). Test value: fixtures assert the exact byte stream without
/// a port to observe.
static LED_TX_LOG: narf_lib::sync::SharedRegistryLock<alloc::vec::Vec<u8>> =
    narf_lib::sync::SharedRegistryLock::new(alloc::vec::Vec::new());

/// Recording cap for `LED_TX_LOG`.
const LED_TX_LOG_CAP: usize = 256;

/// Write one byte of the LED exchange: recorded in `LED_TX_LOG`
/// and, once the controller is initialised, driven onto the data
/// port. In the test harness `init()` never ran, so fixtures
/// exercise the full state machine with no port I/O.
fn led_write_byte(byte: u8) {
    {
        let mut log = LED_TX_LOG.lock();
        if log.len() < LED_TX_LOG_CAP {
            log.push(byte);
        }
    }
    if STATE.initialized.load(Ordering::Acquire) {
        // SAFETY: 0x60 is the i8042 data port and init() has run, so
        // the port is owned by this driver. The state machine
        // serialises LED bytes against each other; interleaving
        // into a polled init exchange cannot happen because the
        // sink is only registered at the end of init().
        unsafe { outb(PS2_DATA, byte) };
    }
}

/// Input-core LED sink for the i8042 keyboard node (registered in
/// `init()`). Runs in task context (the console's lock keys, evdev
/// `write()`), and could in an interrupt; it never waits — it records the
/// new desired bitmap and, if no exchange is in flight, writes the
/// Set-LEDs command byte. The rest of the exchange is driven by
/// `led_route_byte` from the receive path.
pub fn on_led_state(leds: u16) {
    let mut tx = LED_TX.lock();
    tx.desired = leds;
    // The data byte that is on its way may say it already.
    tx.leds_due = tx.phase != LedPhase::AwaitDataAck
        || tx.command != KBD_SET_LEDS
        || tx.data != ps2_led_byte(leds);
    if tx.phase == LedPhase::Idle {
        tx.start_next();
    }
}

/// Input-core sink for the repeat rate of the keyboard (`atkbd_set_repeat_rate`):
/// send the next step that is not faster than `[delay, period]`, and say which that
/// is. Never waits, as [`on_led_state`].
pub fn on_rep([delay, period]: [u32; 2]) -> [u32; 2] {
    const PERIODS: [u32; 32] = [
        33, 37, 42, 46, 50, 54, 58, 63, 67, 75, 83, 92, 100, 109, 116, 125, 133, 149, 167, 182,
        200, 217, 232, 250, 270, 303, 333, 370, 400, 435, 470, 500,
    ];
    const DELAYS: [u32; 4] = [250, 500, 750, 1000];
    let step = |table: &[u32], ms: u32| {
        table
            .iter()
            .position(|&value| value >= ms)
            .unwrap_or(table.len() - 1)
    };
    let (delay, period) = (step(&DELAYS, delay), step(&PERIODS, period));
    let mut tx = LED_TX.lock();
    tx.rate = ((delay << 5) | period) as u8;
    tx.rate_due = true;
    if tx.phase == LedPhase::Idle {
        tx.start_next();
    }
    [DELAYS[delay], PERIODS[period]]
}

/// Feed one received byte into the exchange in flight. Returns `true`
/// when the byte was a protocol response (ACK / RESEND) consumed by
/// the exchange. A byte that is neither — e.g. a scancode arriving
/// mid-exchange — aborts the exchange and returns `false`: it is
/// NEVER swallowed; the caller decodes it as a key.
fn led_route_byte(byte: u8) -> bool {
    let mut tx = LED_TX.lock();
    let phase = tx.phase;
    if phase == LedPhase::Idle {
        return false;
    }
    if byte == KBD_ACK {
        match phase {
            LedPhase::AwaitCmdAck => {
                let data = if tx.command == KBD_SET_LEDS {
                    tx.leds_due = false;
                    ps2_led_byte(tx.desired)
                } else {
                    tx.rate_due = false;
                    tx.rate
                };
                tx.data = data;
                tx.phase = LedPhase::AwaitDataAck;
                tx.retries = 0;
                led_write_byte(data);
            }
            // Data byte ACKed: exchange complete. If the core state moved while
            // it was in flight, a follow-up exchange starts at once.
            _ => tx.start_next(),
        }
        true
    } else if byte == KBD_RESEND {
        if tx.retries < LED_RESEND_MAX {
            tx.retries += 1;
            led_write_byte(if phase == LedPhase::AwaitCmdAck {
                tx.command
            } else {
                tx.data
            });
        } else {
            // It does not take this one.
            if tx.command == KBD_SET_LEDS {
                tx.leds_due = false;
            } else {
                tx.rate_due = false;
            }
            tx.start_next();
        }
        true
    } else {
        // The rate goes again with the next exchange, the LEDs with their next change.
        tx.rate_due |= tx.command == KBD_SET_RATE;
        tx.phase = LedPhase::Idle;
        tx.retries = 0;
        false
    }
}

/// Test hook: snapshot of every LED-exchange byte written so far.
#[doc(hidden)]
pub fn __led_tx_log_for_test() -> alloc::vec::Vec<u8> {
    LED_TX_LOG.lock().clone()
}

/// Test hook: `true` when no LED exchange is in flight.
#[doc(hidden)]
pub fn __led_tx_idle_for_test() -> bool {
    LED_TX.lock().phase == LedPhase::Idle
}

/// Translate a single scancode-set-1 make/break byte (without the
/// 0x80 release bit) into a `KeyCode`. `extended` indicates the byte
/// followed an `0xE0` escape.
///
/// The E0 table is the extended-key block of scancode set 1 (IBM
/// PS/2 Hardware Interface Technical Reference, scan code set 1;
/// the same key assignments Linux's atkbd reports). The navigation
/// cluster, keypad Enter / Divide, Print Screen, and the Meta /
/// Menu keys all live behind the E0 prefix, sharing make-code
/// values with unrelated keypad keys — the prefix is the only
/// thing distinguishing e.g. Home (E0 0x47) from keypad 7 (0x47).
/// One E0 byte is *not* a key and never reaches this function: the
/// "fake shift" 0x2A the keyboard wraps around Print Screen (and
/// inserts around some other E0 keys), consumed by `process_byte`.
fn decode(byte: u8, extended: bool) -> KeyCode {
    if extended {
        return match byte {
            0x1C => KeyCode::KpEnter,
            0x1D => KeyCode::RightCtrl,
            0x35 => KeyCode::KpSlash,
            0x37 => KeyCode::SysRq, // Print Screen
            0x38 => KeyCode::RightAlt,
            0x47 => KeyCode::Home,
            0x48 => KeyCode::Up,
            0x49 => KeyCode::PageUp,
            0x4B => KeyCode::Left,
            0x4D => KeyCode::Right,
            0x4F => KeyCode::End,
            0x50 => KeyCode::Down,
            0x51 => KeyCode::PageDown,
            0x52 => KeyCode::Insert,
            0x53 => KeyCode::Delete,
            0x5B => KeyCode::LeftMeta,
            0x5C => KeyCode::RightMeta,
            0x5D => KeyCode::Menu,
            _ => KeyCode::Unknown,
        };
    }
    // Plain set-1 mapping. Set-1 make codes 1..=83, F11 and F12 match
    // Linux evdev KEY_* values 1:1; the keycodes past those belong to
    // other scancodes (96 is KP Enter, `E0 1C`).
    match byte {
        0x01..=0x53 | 0x57 | 0x58 => KeyCode::from_evdev(byte as u16),
        _ => KeyCode::Unknown,
    }
}

/// Set by [`scancode`] on keys behind an `0xE0` prefix.
const SCAN_EXTENDED: u8 = 0x80;

/// The scancode Linux's atkbd gives a set-1 make code
/// (`atkbd_compat_scancode`): the make code itself, with bit 7 set behind
/// an `0xE0` prefix. It is the `MSC_SCAN` value and the keymap index, so
/// Right Ctrl (0x9D) and Left Ctrl (0x1D) stay apart.
fn scancode(make: u8, extended: bool) -> u32 {
    u32::from(if extended { make | SCAN_EXTENDED } else { make })
}

/// `atkbd_compat_scancode` of Pause, which atkbd files under `E0 45`.
const SCAN_PAUSE: u32 = 0xC5;

/// Size of atkbd's keycode table (`ATKBD_KEYMAP_SIZE`).
const KEYMAP_SIZE: usize = 512;

/// Keys [`decode`] has no `KeyCode` for: the international and F13..F15
/// keys, then the `0xE0` media, browser and power keys. `(scancode,
/// keycode)`, the assignments of `atkbd_set2_keycode` seen through
/// `atkbd_unxlate_table` (Linux `drivers/input/keyboard/atkbd.c`).
const EXTRA_KEYS: &[(u8, u16)] = &[
    (0x54, 99),  // KEY_SYSRQ (Alt + Print Screen)
    (0x56, 86),  // KEY_102ND
    (0x59, 117), // KEY_KPEQUAL
    (0x5C, 95),  // KEY_KPJPCOMMA
    (0x5D, 183), // KEY_F13
    (0x5E, 184), // KEY_F14
    (0x5F, 185), // KEY_F15
    (0x70, 93),  // KEY_KATAKANAHIRAGANA
    (0x73, 89),  // KEY_RO
    (0x76, 85),  // KEY_ZENKAKUHANKAKU
    (0x77, 91),  // KEY_HIRAGANA
    (0x78, 90),  // KEY_KATAKANA
    (0x79, 92),  // KEY_HENKAN
    (0x7B, 94),  // KEY_MUHENKAN
    (0x7D, 124), // KEY_YEN
    (0x7E, 121), // KEY_KPCOMMA
    (0x90, 165), // KEY_PREVIOUSSONG
    (0x99, 163), // KEY_NEXTSONG
    (0xA0, 113), // KEY_MUTE
    (0xA1, 140), // KEY_CALC
    (0xA2, 164), // KEY_PLAYPAUSE
    (0xA4, 166), // KEY_STOPCD
    (0xAE, 114), // KEY_VOLUMEDOWN
    (0xB0, 115), // KEY_VOLUMEUP
    (0xB2, 172), // KEY_HOMEPAGE
    (0xC5, 119), // KEY_PAUSE
    (0xC6, 119), // KEY_PAUSE (Ctrl + Break)
    (0xCC, 112), // KEY_MACRO
    (0xCE, 118), // KEY_KPPLUSMINUS
    (0xDE, 116), // KEY_POWER
    (0xDF, 142), // KEY_SLEEP
    (0xE3, 143), // KEY_WAKEUP
    (0xE5, 217), // KEY_SEARCH
    (0xE6, 156), // KEY_BOOKMARKS
    (0xE7, 173), // KEY_REFRESH
    (0xE8, 128), // KEY_STOP
    (0xE9, 159), // KEY_FORWARD
    (0xEA, 158), // KEY_BACK
    (0xEB, 157), // KEY_COMPUTER
    (0xEC, 155), // KEY_MAIL
    (0xED, 226), // KEY_MEDIA
    (0xEF, 112), // KEY_MACRO
];

/// The keymap the keyboard starts with, indexed by [`scancode`].
fn default_keymap() -> Keymap {
    let mut table = alloc::vec![key::KEY_RESERVED; KEYMAP_SIZE];
    for make in 0..SCAN_EXTENDED {
        for extended in [false, true] {
            match decode(make, extended) {
                KeyCode::Unknown => {}
                code => table[scancode(make, extended) as usize] = code as u16,
            }
        }
    }
    for &(scan, code) in EXTRA_KEYS {
        table[usize::from(scan)] = code;
    }
    Keymap::dense(&table)
}

/// Test hook: the keymap a fresh keyboard gets.
#[doc(hidden)]
pub fn __default_keymap_for_test() -> Keymap {
    default_keymap()
}

/// Emit one decoded key event: the legacy global ring (for the FB
/// status panel / console consumer) and the evdev node, if
/// registered. Both go by the node's keymap, so an `EVIOCSKEYCODE`
/// remap reaches the console too.
fn emit_key(code: KeyCode, pressed: bool, scan: u32) {
    let raw = KBD_NODE_PTR.load(Ordering::Acquire);
    if raw.is_null() {
        let _ = push_key(code, pressed);
    } else {
        // SAFETY: `raw` was written once in init() (before IRQs were
        // armed) as `Arc::as_ptr` of the node, just null-checked, and
        // the Arc is kept alive by KBD_EVDEV_NODE + ROUTER for the
        // device's lifetime — so the borrow is valid and aligned.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let node_ref: &DeviceNode = unsafe { &*raw };
        let console = node_ref.console_key_for(scan, code);
        dispatch_key_with_scan_to_node(node_ref, code as u16, pressed, scan);
        let _ = push_key(console, pressed);
    }
}

/// Advance the Pause key's 0xE1 sequence matcher by one byte.
///
/// Scancode set 1 gives Pause no ordinary make/break pair: a press
/// emits the whole six-byte frame `E1 1D 45 E1 9D C5` and a release
/// emits nothing. We mirror Linux atkbd: report the press when the
/// `45` lands and the release when the trailing `C5` lands, so
/// userspace sees a normal momentary key. A malformed tail releases an
/// already-reported press. Return false on mismatch so the current byte
/// can start a new key/prefix; bytes accepted as part of E1 never leak as
/// unrelated Ctrl or NumLock events.
fn e1_step(byte: u8) -> bool {
    let stage = STATE.e1_stage.load(Ordering::Acquire);
    let (next, emit) = match (stage, byte) {
        (E1_GOT_PREFIX, 0x1D) => (E1_GOT_MAKE_1D, None),
        (E1_GOT_MAKE_1D, 0x45) => (E1_GOT_PRESS, Some(true)),
        (E1_GOT_PRESS, 0xE1) => (E1_GOT_PREFIX2, None),
        (E1_GOT_PREFIX2, 0x9D) => (E1_GOT_REL_9D, None),
        (E1_GOT_REL_9D, 0xC5) => (E1_IDLE, Some(false)),
        _ => {
            STATE.e1_stage.store(E1_IDLE, Ordering::Release);
            if matches!(stage, E1_GOT_PRESS | E1_GOT_PREFIX2 | E1_GOT_REL_9D) {
                emit_key(KeyCode::Pause, false, SCAN_PAUSE);
            }
            return false;
        }
    };
    STATE.e1_stage.store(next, Ordering::Release);
    if let Some(pressed) = emit {
        emit_key(KeyCode::Pause, pressed, SCAN_PAUSE);
    }
    true
}

/// Process one byte from the keyboard channel through the decode
/// state machine (E1/Pause matcher, E0 latch, fake-shift filter)
/// and emit the resulting key event, if any. Shared verbatim by
/// the IRQ handler and the test-only synthetic byte stream, so
/// fixtures exercise exactly the production pipeline.
fn process_byte(byte: u8) {
    // Consume valid E1 bytes, but retry mismatches as the start of a new
    // key or prefix so a truncated frame cannot swallow the next key.
    if STATE.e1_stage.load(Ordering::Acquire) != E1_IDLE && e1_step(byte) {
        return;
    }
    if byte == 0xE1 {
        STATE.extended.store(false, Ordering::Release);
        STATE.e1_stage.store(E1_GOT_PREFIX, Ordering::Release);
        return;
    }
    if byte == 0xE0 {
        STATE.extended.store(true, Ordering::Release);
        return;
    }

    let pressed = byte & 0x80 == 0;
    let make = byte & 0x7F;
    let extended = STATE.extended.swap(false, Ordering::AcqRel);
    // Fake shift: the keyboard wraps Print Screen's make in
    // `E0 2A …` and its break in `… E0 AA`, and inserts the same
    // pair around some other E0 keys (`E0 36` for the right one).
    // Behind an E0 prefix these are not the shift keys — swallow them,
    // as Linux atkbd does, or Print Screen would also toggle a
    // phantom shift.
    if extended && matches!(make, 0x2A | 0x36) {
        return;
    }
    emit_key(decode(make, extended), pressed, scancode(make, extended));
}

/// IRQ-1 handler. Under [`PORT_LOCK`], takes the controller's byte if
/// it still holds one and runs it through the decode state machine (or,
/// if the status says it is a mouse byte, the mouse decoder).
///
/// # Safety
/// IRQ context only.
pub unsafe fn on_irq1() {
    let port = PORT_LOCK.lock();
    if i8042_pm::interrupt_locked() {
        return;
    }
    // `i8042_interrupt`: an interrupt whose byte another reader (`poll`
    // on another CPU) already took carries no data.
    let Some((status, byte)) = read_byte_locked() else {
        return;
    };
    if status & STATUS_AUX_DATA != 0 {
        drop(port);
        i8042_pm::AUX.wakeup_event();
        crate::i8042_mouse::feed_aux_byte(byte);
        return;
    }
    i8042_pm::KBD.wakeup_event();
    keyboard_byte(byte);
}

/// Wait until no handler of the two port interrupts runs any more. Either
/// one can carry a byte of either port. Task context, without [`PORT_LOCK`],
/// which the handlers take.
pub(crate) fn synchronize_port_irqs() {
    for vector in [
        &narf_input::I8042_KBD_IRQ_VECTOR,
        &narf_input::I8042_MOUSE_IRQ_VECTOR,
    ] {
        let vector = vector.load(Ordering::Acquire);
        if vector != 0 {
            narf_interrupts::synchronize_irq(vector);
        }
    }
}

/// Linux `i8042_lock`: one reader of the controller at a time. The IRQ
/// handlers and [`poll`] run at once on different CPUs while a prompt
/// polls with the BSP's interrupts masked. Reading the data port after
/// another reader emptied the output buffer returns the last byte again,
/// a keystroke typed twice, and two decoders fed in parallel reorder keys:
/// the console prompt got a wrong passphrase that way. Keyboard bytes are
/// decoded under the lock, so they stay in order.
pub(crate) static PORT_LOCK: narf_lib::sync::IrqSafeSpinLock<()> =
    narf_lib::sync::IrqSafeSpinLock::new(());

/// Take the controller's byte if it holds one: `(status, byte)`. The
/// caller holds [`PORT_LOCK`].
pub(crate) fn read_byte_locked() -> Option<(u8, u8)> {
    // SAFETY: status-register read at CPL 0; 0x64 is the i8042 status
    // port and the read has no side effects.
    let status = unsafe { inb(PS2_STATUS) };
    if status & STATUS_OUTPUT_FULL == 0 {
        return None;
    }
    // SAFETY: data-port read with the output buffer full; it consumes
    // exactly the byte the status read reported.
    Some((status, unsafe { inb(PS2_DATA) }))
}

/// A byte from the keyboard port: an LED exchange reply (ACK / RESEND for
/// an in-flight Set LEDs is a protocol byte, not a scancode), or a
/// scancode. The caller holds [`PORT_LOCK`].
pub(crate) fn keyboard_byte(byte: u8) {
    if !led_route_byte(byte) {
        process_byte(byte);
    }
}

/// Receive by polling, for code that runs with interrupts masked: the
/// boot credential prompt runs inside the initcalls, before the BSP
/// first enables interrupts, so IRQ1 never fires there (it may on another
/// CPU, which [`PORT_LOCK`] orders against this). Linux `i8042_interrupt`
/// does the same status-then-data read: the status register's AUX bit
/// says which port the byte came from. Keyboard bytes take the IRQ
/// handler's exact path (LED exchange, then the decoder); mouse bytes go
/// to the mouse packet decoder so its framing stays in sync. Registered
/// with `narf_input::register_keyboard_poller` once the controller is up.
///
/// Task context also makes this the service point the ALPS IRQ feed
/// cannot provide itself: a pending ALPS reconnect (the resync
/// threshold tripped) is run here, and a stale stashed interleaved
/// packet is flushed — both are armed by the feed, never run by it.
pub fn poll() {
    for _ in 0..POLL_BURST {
        let port = PORT_LOCK.lock();
        let Some((status, byte)) = read_byte_locked() else {
            // No more bytes: fall through to the ALPS service
            // points below (a stale stash flushes exactly
            // when the stream goes quiet).
            break;
        };
        if status & STATUS_AUX_DATA != 0 {
            drop(port);
            crate::i8042_mouse::feed_aux_byte(byte);
        } else {
            keyboard_byte(byte);
        }
    }
    crate::i8042_mouse::service_alps_reconnect();
    crate::i8042_mouse::flush_stale_alps_interleaved();
}

/// Test-only: process a synthetic byte stream through the same
/// decode + modifier pipeline the IRQ handler uses, without
/// touching the I/O ports. Each pushed event also lands in the
/// global ring AND the evdev node.
pub fn feed_bytes_for_test(bytes: &[u8]) {
    for &b in bytes {
        if led_route_byte(b) {
            continue;
        }
        process_byte(b);
    }
}

#[doc(hidden)]
pub fn __reset_for_test() {
    STATE.extended.store(false, Ordering::Release);
    STATE.e1_stage.store(E1_IDLE, Ordering::Release);
    narf_input::__reset_modifiers_for_test();
    *LED_TX.lock() = LedTx::new();
    LED_TX_LOG.lock().clear();
    // Seeded registrations are fixture-owned: the fixture that
    // seeds one unregisters it via the drop hook. Clear the
    // cached pointer here so a later decode test cannot dispatch
    // into a fixture node.
    KBD_NODE_PTR.store(core::ptr::null_mut(), Ordering::Release);
    *KBD_EVDEV_NODE.lock() = None;
    *KBD_EVDEV_ID.lock() = None;
}
