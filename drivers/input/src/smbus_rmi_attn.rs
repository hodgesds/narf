// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMBus RMI4 attention pump (issue #1682).
//!
//! Follow-up to the transport in [`crate::smbus_rmi`]: the
//! transport can probe and read registers, but a bound SMBus
//! touchpad produced no input events — nothing serviced the
//! attention line that signals "data ready". This module routes
//! that line and pumps the reports.
//!
//! ## Attention source
//!
//! Linux gets the ATTN interrupt from the PS/2 companion driver
//! (`drivers/input/mouse/psmouse-smbus.c` hands the Synaptics
//! SMBus client its IRQ); NARF has no such companion. The line
//! is routed here from firmware instead: the touchpad's ACPI
//! node declares the attention line as a `_CRS` `GpioInt`
//! resource (ACPI 6.5 §6.4.3.8), exactly the resource
//! `i2c-hid-bind` already decodes for HID touchpads. The scan
//! ([`resolve_attn_gpio`]) takes the first `SYNA*` node whose
//! `_CRS` carries a `GpioInt` and *no* `I2cSerialBus` — a node
//! with an `I2cSerialBus` belongs to the I2C-HID path, which
//! owns that node's IRQ already — and registers the pin through
//! the shared GPIO registry
//! (`narf_drivers_gpio::registry::find` +
//! `GpioController::register_irq`), mirroring `i2c-hid-bind`.
//! No IRQ number, GPIO pin, or `_CRS` interpretation is
//! invented: every value comes from the firmware's own `_CRS`
//! decode, and a failed registration falls back to polling
//! instead of claiming a line that isn't there.
//!
//! ## Pump
//!
//! The ISR ([`on_smbus_rmi_attn`]) only flips a wake flag —
//! the same wake-flag shape `i2c-hid-bind` uses. The pump task
//! ([`pump_task`]) waits on the flag, then runs one synchronous
//! service pass ([`service_attn`]) against the shared SMBus
//! controller:
//!
//! 1. Read the F$01 interrupt-status registers. F$01 data byte 0 is
//!    the device status (`F01DeviceStatus`, app notes §4.5.5);
//!    the interrupt-status bytes follow at `data_base + 1`
//!    (Linux `rmi_driver.c` `rmi_process_interrupt_requests`
//!    reads `f01->data_base_addr + 1`). Every status register
//!    the probe maps is read — `ceil(irq_count / 8)` bytes —
//!    and ANDed with the probe's host-side enabled mask
//!    (issue #2786) before dispatch, so sources past the first
//!    byte reach the pump and disabled sources (F$11/F$12 rel,
//!    F$54) do not. The read also acknowledges the interrupt
//!    at the device, so a masked status of zero means
//!    "spurious wake, nothing to do".
//!    When the F$01 source bit is set, the device-status byte
//!    itself is read too (issue #2774, Linux `rmi_f01_attention`,
//!    `rmi_f01.c:1244`): a reset is recovered inline — the
//!    host-side transport state is dropped, stale contacts are
//!    released, and the whole per-function config is re-run
//!    (issue #2776) — and the pass ends there, since any
//!    F$12/F$30 data in the same ATTN is pre-reset state.
//! 2. Dispatch on the source bitmap via the probe's
//!    interrupt map (the same `source_mask_for` the HID pump
//!    uses): F$12 (or F$11) data is read back through the
//!    transport and decoded with the shared `rmi4_core`
//!    decoders; F$30 buttons are read when the F$30 source
//!    fired. Frames are delivered through the shared
//!    [`Rmi4PumpState::pump_contacts`].
//!
//! One deliberate divergence from the HID pump
//! (`i2c_hid_bind::pump_rmi_attn`): a buttons-only ATTN still
//! pumps (with an empty contact list) so a click with no
//! finger down updates BTN_LEFT instead of being dropped.
//!
//! ## Shared-controller coordination
//!
//! The platform SMBus controller is shared with hwmon (JC42)
//! and the SBS battery driver, all through
//! `smbus::with_controller` — one short lock-protected
//! transaction at a time, never held across an await. The pump
//! keeps that contract: every service pass runs inside a
//! single `with_controller` closure, the transport is rebuilt
//! per pass from pump-carried session state (see
//! [`SmbusRmiSessionState`]), and no pass ever bypasses the
//! shared ownership to touch the bus. The coordinated-poll
//! fallback samples the F$01 interrupt-status registers per tick
//! (16 ms); full F$12/F$30 reads happen only when an enabled
//! source bit is set, so the steady-state bus cost is one
//! short status read per tick — the same order as a hwmon sample.
//!
//! ## Bring-up
//!
//! The pump task first reads the F$01 device-status byte
//! (issue #2774): a device that reset before the pump started
//! reports it here, and the pump answers with an explicit reset
//! command (Linux `rmi_initial_reset`), drops the host-side
//! transport state the reset flushed, and sleeps the 100 ms
//! reset delay before running the whole per-function config
//! (issue #2776) via the in-tree [`configure_functions`]
//! helper — the F$01 control byte (sleep normal, `CONFIGURED`,
//! read-modify-write), the IRQ-enable mask, and the
//! F$11/F$12/F$30 control write-backs — the standard "host has
//! configured the device" handshake Linux's `rmi_f01` config
//! performs during probe, without which the silicon is not
//! required to assert ATTN. A failed status read or control
//! write is logged, not fatal: the pump still runs and services
//! whatever ATTNs arrive.
//!
//! ## Teardown
//!
//! NARF has no hot-unbind event for the touchpad, so teardown
//! is the pump's exit: when the SMBus controller goes away the
//! pump releases every tracked contact (`Rmi4PumpState::
//! release_all`, so no ghost finger stays down in userspace)
//! and the ATTN GPIO registration drops with `AttnIrqLine`.
//! The session state itself lives only in the pump task, so
//! nothing stale survives the exit.
//!
//! ## Remainders
//!
//! - NARF holds a host-side enabled-interrupt mask (issue
//!   #2786, `Rmi4DeviceProbe::enabled_irq_mask`, the union of
//!   the masks of the functions the pumps dispatch) and ANDs
//!   the status registers with it before dispatch; the
//!   device-side F$01 IRQ-enable mask is programmed on every
//!   config run (`apply_irq_mask`, issue #2776) — Linux's
//!   "re-read the IRQ mask" step in
//!   `rmi_driver_reset_handler`, read-modify-write.
//! - A device stuck unconfigured that keeps asserting the F$01
//!   source is recovered on every pass (one config re-run per
//!   16 ms poll tick); the recovery itself cannot wedge the
//!   pump, but a wedged device still needs a power cycle.
//!
//! The F$12 object count and the axis ranges used to be
//! placeholders (5 objects, decoder field widths); they now
//! come from the F$11/F$12 sensor-maximum queries decoded at
//! probe time (`Rmi4DeviceProbe::f12_max_objects` /
//! `sensor_bounds`), falling back to the old placeholders
//! when a query read fails.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_aml::resource::ResourceItem;
use narf_drivers_gpio::{GpioIrqConfig, GpioPull};
use narf_input::evdev::{bus, dispatch_key_to_node, DeviceCaps, DeviceNode, InputId, ROUTER};
use narf_input::rmi4::{F11RelReport, TouchpadReport};

use crate::hid_rmi::USB_VENDOR_ID_SYNAPTICS;
use crate::i2c_hid_bind::GpioWake;
use crate::i2c_hid_touch::build_rmi_caps;
use crate::rmi4_core::{
    configure_functions, decode_f12_data1, decode_f30_buttons, find_function, flip_y_axis,
    issue_f01_reset, read_f01_status, recover_from_reset, Rmi4Contact, Rmi4DeviceProbe,
    Rmi4PumpState, Rmi4Transport, TransportError, F01_DEVICE_CONTROL, F11_2D_TOUCHPAD,
    F12_2D_TOUCHPAD_NEXT, F12_OBJECT_SIZE, F30_GPIO_LED, RMI_DEFAULT_RESET_DELAY_MS,
};
use crate::smbus_rmi::{
    probe_smbus_rmi_with_state, SmbusRmiSessionState, SmbusRmiTransport, SMBUS_RMI_DEFAULT_ADDR,
};

/// Coordinated-poll fallback interval (issue #1682): with no
/// routable ATTN IRQ the pump samples the F$01 interrupt-status
/// byte at this cadence. 16 ms ≈ 60 Hz touch rate; the
/// steady-state cost is one SMBus byte-read per tick through
/// the shared controller (see the module docs).
pub const SMBUS_RMI_POLL_INTERVAL_MS: u64 = 16;

// ── Attention GPIO routing ─────────────────────────────────────────

/// Wake source signalled by the ATTN GPIO ISR. The pump task waits
/// on it; the ISR never touches the bus or the pump state.
static ATTN_WAKE: GpioWake = GpioWake::new();

/// GPIO ISR shim for the SMBus RMI4 ATTN line. The controller
/// dispatches this only for the registered pin, so the pin
/// argument needs no check — signal the pump and return.
fn on_smbus_rmi_attn(_pin: u16) {
    ATTN_WAKE.signal();
}

/// A routable ATTN line, decoded from a touchpad ACPI node's
/// `_CRS` `GpioInt` resource. Every field comes from firmware;
/// nothing here is a hard-coded pin or IRQ number.
#[derive(Clone, Debug)]
pub struct AttnGpio {
    /// ACPI path of the touchpad node (e.g. `\_SB.PCI0.TPAD`).
    pub acpi_path: String,
    /// The node's `_HID` (a `SYNAxxxx` id).
    pub acpi_hid: String,
    /// `GpioInt::resource_source` — ACPI path of the parent
    /// GPIO block, resolved via the GPIO registry.
    pub gpio_path: String,
    /// First pin listed in the `GpioInt` resource.
    pub pin: u16,
    /// Pull configuration from the `GpioInt` pin-config byte.
    pub pull: GpioPull,
    /// Trigger / polarity from the `GpioInt` flags.
    pub cfg: GpioIrqConfig,
}

/// Locate the SMBus touchpad's attention line in the ACPI
/// namespace: the first `SYNA*` node whose `_CRS` carries a
/// `GpioInt` and no `I2cSerialBus`. A node with an
/// `I2cSerialBus` is an I2C-HID device — `i2c-hid-bind` owns
/// that node's IRQ already, so it is skipped, not double
/// claimed. Returns `None` when no such node exists (firmware
/// without a touchpad ACPI node, or a node the AML resource
/// decoder cannot evaluate) — the caller then falls back to
/// the coordinated poll.
pub fn resolve_attn_gpio() -> Option<AttnGpio> {
    for path in narf_aml::list_all_device_paths() {
        let Some(hid) = narf_aml::device_hid(&path) else {
            continue;
        };
        if !hid.starts_with("SYNA") {
            continue;
        }
        let Ok(items) = narf_aml::prt_crs::evaluate_crs_for(&path) else {
            continue;
        };
        let mut gpio: Option<(String, Option<u16>, bool, u8, u8)> = None;
        let mut has_i2c = false;
        for it in &items {
            match it {
                ResourceItem::I2cSerialBus { .. } => has_i2c = true,
                ResourceItem::GpioInt {
                    level_triggered,
                    polarity,
                    pin_config,
                    pins,
                    resource_source,
                    ..
                } => {
                    gpio = Some((
                        resource_source.to_string(),
                        pins.first().copied(),
                        *level_triggered,
                        *polarity,
                        *pin_config,
                    ));
                }
                _ => {}
            }
        }
        if has_i2c {
            continue;
        }
        let Some((gpio_path, Some(pin), level_triggered, polarity, pin_config)) = gpio else {
            continue;
        };
        return Some(AttnGpio {
            acpi_path: path,
            acpi_hid: hid,
            gpio_path,
            pin,
            pull: match pin_config {
                1 => GpioPull::Up,
                2 => GpioPull::Down,
                3 => GpioPull::None,
                _ => GpioPull::Default,
            },
            cfg: GpioIrqConfig {
                level_triggered,
                polarity,
            },
        });
    }
    None
}

// ── ATTN service (sync, transport-neutral) ─────────────────────────

/// Read the F$30 button bitmap when the F$30 source bit fired
/// in this ATTN and map it through the probe-time per-GPIO key
/// map (issue #2782). Returns `Some((left, right, middle))` on
/// a successful read and `None` when the button state is unknown
/// this frame (no F$30 function, no F$30 source, or the register
/// read failed) — the pump then holds the previous button state
/// instead of synthesising a release. Sync mirror of the HID
/// pump's `read_rmi_buttons`. Lines the key map leaves reserved
/// (LED lines, non-button GPIOs) contribute nothing here — the
/// old bit-0-only collapse could flip BTN_LEFT from a line that
/// is not a button at all.
fn read_smbus_rmi_buttons(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
    sources: u32,
) -> Option<((bool, bool, bool), [bool; 3])> {
    let f30 = probe.f30.as_ref()?;
    if sources & probe.source_mask_for(F30_GPIO_LED) == 0 {
        return None;
    }
    // F$30 data registers: one bit per GPIO, active-low. Read
    // enough bytes for the probe-time GPIO/LED line count
    // (capped at 32 lines / 4 bytes).
    let nbytes = (probe.f30_gpio_count.min(32) as usize).div_ceil(8).max(1);
    let mut buf = alloc::vec![0u8; nbytes];
    if transport.read_block(f30.data_addr(), &mut buf).is_err() {
        return None;
    }
    match decode_f30_buttons(&buf, probe.f30_gpio_count) {
        Ok(bitmap) => Some((
            probe.f30_buttons.buttons(bitmap),
            probe.f30_buttons.extra_buttons(bitmap),
        )),
        Err(_) => None,
    }
}

/// Service one attention: read the F$01 interrupt-status
/// registers and pump whatever they report through the shared
/// [`Rmi4PumpState`].
///
/// The status read acknowledges the interrupt at the device.
/// All `ceil(irq_count / 8)` status registers are read
/// (`data_base + 1`, Linux `rmi_driver.c`
/// `rmi_process_interrupt_requests` reads `num_of_irq_regs`
/// bytes there) and ANDed with the probe's host-side enabled
/// mask ([`Rmi4DeviceProbe::enabled_irq_mask`]) before
/// dispatch — sources past the first byte now reach the pump,
/// and sources Linux disabled (an F$11/F$12 rel source, F$54)
/// no longer dispatch (issue #2786). A zero masked status
/// means "spurious wake" (`Ok(0)`). A failed status read is an
/// `Err` — the bus is wedged and the caller retries on the
/// next wake/poll. A failed data read after a successful status
/// read is likewise an `Err` (issue #2773): Linux returns
/// `IRQ_RETVAL(error)` on the failed read (`rmi_f12.c:256`,
/// `rmi_f11.c:1297`), and NARF logs it here so the pump task's
/// consecutive-error tally counts it, instead of swallowing it
/// as `Ok(0)`. The pump loop continues either way — the next
/// ATTN carries current state — but the failure is now visible.
/// A failed *decode* of a successfully-read frame still returns
/// `Ok(0)`: the bytes arrived, they just do not form a frame,
/// and the next ATTN supersedes them.
///
/// Returns the number of `TouchEvent`s pushed to the global
/// ring. F$12 takes precedence over F$11 (a device never
/// exposes both as its touch sensor); a buttons-only ATTN
/// still pumps with an empty contact list so the mapped button state updates.
pub fn service_attn(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
    state: &mut Rmi4PumpState,
    node: Option<&DeviceNode>,
) -> Result<usize, TransportError> {
    let f01 = find_function(&probe.table, F01_DEVICE_CONTROL)
        .copied()
        .ok_or(TransportError::Protocol)?;
    // F$01 data byte 0 is the device status; the
    // interrupt-status bytes follow at `data_base + 1` (see the
    // module docs). Read every status register the probe maps
    // — at most 4, since the interrupt map holds at most 32
    // sources — and mask with the enabled-function mask before
    // dispatch, exactly like Linux's `bitmap_and` in
    // `rmi_process_interrupt_requests`.
    let nregs = probe.num_irq_status_regs().clamp(1, 4);
    let mut status = [0u8; 4];
    transport.read_block(f01.data_addr() + 1, &mut status[..nregs])?;
    let raw = u32::from_le_bytes(status);
    let sources = raw & probe.enabled_irq_mask();
    if sources == 0 {
        return Ok(0);
    }
    // F$01-source ATTN: the device's own status changed — read
    // the device-status byte (issue #2774, Linux
    // `rmi_f01_attention`, `rmi_f01.c:1244`). A reset is
    // recovered inline (transport state cleared, stale contacts
    // released, whole per-function config re-run — issue #2776)
    // and the pass ends here:
    // any F$12/F$30 data in this ATTN is pre-reset state, and
    // the next ATTN carries current state. A failed status read
    // falls through to normal pumping — a wedged status byte
    // must not wedge the pump. Bootloader mode and hard-fault
    // codes are warned about, not recovered (Linux observes
    // them but recovers only resets).
    if sources & probe.source_mask_for(F01_DEVICE_CONTROL) != 0 {
        if let Ok(dev_status) = read_f01_status(transport, probe) {
            if dev_status.flash_programming_mode {
                let _ = writeln!(
                    narf_console::Writer,
                    "  smbus-rmi-pump: device in bootloader mode, please update firmware",
                );
            }
            if dev_status.reset_detected() {
                let _ = writeln!(
                    narf_console::Writer,
                    "  smbus-rmi-pump: device reset detected (status code {}); recovering",
                    dev_status.status_code,
                );
                let released = recover_from_reset(transport, probe, state, node)?;
                return Ok(released);
            }
            if dev_status.status_is_fault() {
                let _ = writeln!(
                    narf_console::Writer,
                    "  smbus-rmi-pump: device fault status code {}; no recovery defined",
                    dev_status.status_code,
                );
            }
        }
    }
    // Optional F$03/F$1A/F$21 attention (issue #2783):
    // serviced through the shared handler; state is
    // pump-owned via a thread-local-free static-free
    // reconstruction is wrong, so the handler runs with
    // the probe-derived state stored on the pump state.
    let optional = crate::rmi4_core::service_optional_functions(
        transport,
        probe,
        sources,
        state.optional_state_mut(probe),
    );
    // Emit F$1A capacitive-button keys + F$21 force-click
    // (#2783) instead of discarding the serviced events.
    if let Some(node) = node {
        for &(code, pressed) in &optional.f1a_keys[..optional.f1a_key_count] {
            dispatch_key_to_node(node, code, pressed);
        }
        match optional.force_edge {
            Some(crate::rmi_f21_force::ForceEdge::Pressed) => {
                dispatch_key_to_node(node, 0x110, true)
            }
            Some(crate::rmi_f21_force::ForceEdge::Released) => {
                dispatch_key_to_node(node, 0x110, false)
            }
            _ => {}
        }
    }
    let read = read_smbus_rmi_buttons(transport, probe, sources);
    let buttons = read.map(|(buttons, _)| buttons);
    if let Some((_, extra)) = read {
        state.set_extra_buttons(extra);
    }
    // `pump_rel` takes the left button only (issue #2788); the
    // absolute pump takes the whole triple.
    let btn_left = buttons.map(|(left, _, _)| left);

    // Linux `flip_y` (issue #2789): the flip axis is the decoded
    // sensor maximum — the same bounds the pump normalises
    // against. Flipped here, at contact construction, not in the
    // shared pump: the Elan caller shares that pump and its
    // contacts arrive already flipped from the Elan decoder.
    let bounds = probe.sensor_bounds();
    let max_y = bounds.y_max;

    let f12_mask = probe.source_mask_for(F12_2D_TOUCHPAD_NEXT);
    let f11_mask = probe.source_mask_for(F11_2D_TOUCHPAD);
    if f12_mask != 0 && sources & f12_mask != 0 {
        if let Some(f12) = &probe.f12 {
            // `probe.f12_max_objects()` objects, decoded at
            // probe time from the F$12 Data-1 descriptor
            // (fallback 5).
            let nobj = probe.f12_max_objects();
            let mut buf = alloc::vec![0u8; nobj * F12_OBJECT_SIZE];
            if let Err(e) = transport.read_block(f12.data_addr(), &mut buf) {
                let _ = writeln!(
                    narf_console::Writer,
                    "  smbus-rmi-pump: F$12 data read failed ({:?}); frame dropped",
                    e
                );
                return Err(e);
            }
            if let Ok(objs) = decode_f12_data1(&buf, nobj) {
                let contacts: Vec<Rmi4Contact> = objs
                    .iter()
                    .map(|o| Rmi4Contact {
                        present: o.present && o.tool_type().is_some(),
                        x: o.x as i32,
                        y: flip_y_axis(o.y as i32, max_y),
                        pressure: o.z as i32,
                        touch_major: Some(o.w_x.max(o.w_y) as i32),
                        touch_minor: None,
                        tool_type: o.tool_type(),
                    })
                    .collect();
                return Ok(state.pump_contacts(node, &contacts, buttons, probe.sensor_bounds()));
            }
            let _ = writeln!(
                narf_console::Writer,
                "  smbus-rmi-pump: F$12 data decode failed; frame dropped"
            );
            return Ok(0);
        }
    }
    if f11_mask != 0 && sources & f11_mask != 0 {
        if let Some(f11) = &probe.f11 {
            let nfingers = probe.f11_max_fingers();
            if probe.f11_report_rel() {
                // Rel-only F$11 sensor (issue #2788): the frame
                // is `ceil(n/4)` finger-state bytes + 2 bytes
                // of relative motion per finger — no absolute
                // blocks (`F11RelReport::rel_frame_size` with
                // `has_abs` false, Linux
                // `f11_2d_construct_data`). The deltas are
                // the device's own motion, not a derivation
                // from absolute positions.
                let mut buf = alloc::vec![0u8; F11RelReport::rel_frame_size(nfingers, false)];
                if let Err(e) = transport.read_block(f11.data_base as u16, &mut buf) {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  smbus-rmi-pump: F$11 rel data read failed ({:?}); frame dropped",
                        e
                    );
                    return Err(e);
                }
                return match F11RelReport::parse(&buf, nfingers, false) {
                    Ok(rep) => Ok(state.pump_rel(node, &rep.fingers, btn_left)),
                    Err(e) => {
                        // Only the finger-state header itself
                        // was short (see `F11RelReport::parse`):
                        // the rel offset cannot be located.
                        let _ = writeln!(
                            narf_console::Writer,
                            "  smbus-rmi-pump: F$11 rel frame too short to parse ({:?}); frame dropped",
                            e
                        );
                        Ok(0)
                    }
                };
            }
            // F$11 frame: `TouchpadReport::frame_size` —
            // `ceil(n/4)` finger-state bytes + 5 bytes per
            // finger; the finger count comes from the F$11
            // Query 1 register at probe time (fallback 5).
            // The old `1 + n * 5` allocation was one state
            // byte short for every >= 5-finger part, so
            // `TouchpadReport::parse` failed every frame
            // (issue #2773).
            let mut buf = alloc::vec![0u8; TouchpadReport::frame_size(nfingers)];
            if let Err(e) = transport.read_block(f11.data_addr(), &mut buf) {
                let _ = writeln!(
                    narf_console::Writer,
                    "  smbus-rmi-pump: F$11 data read failed ({:?}); frame dropped",
                    e
                );
                return Err(e);
            }
            match TouchpadReport::parse(&buf, nfingers) {
                Ok(rep) => {
                    let contacts: Vec<Rmi4Contact> = rep
                        .fingers
                        .iter()
                        .map(|f| Rmi4Contact {
                            present: f.present,
                            x: f.x as i32,
                            y: flip_y_axis(f.y as i32, max_y),
                            pressure: f.z as i32,
                            touch_major: Some(f.w_x.max(f.w_y) as i32),
                            touch_minor: None,
                            tool_type: None,
                        })
                        .collect();
                    return Ok(state.pump_contacts(
                        node,
                        &contacts,
                        buttons,
                        probe.sensor_bounds(),
                    ));
                }
                Err(e) => {
                    // Only the finger-state header itself was
                    // short (see `TouchpadReport::parse`):
                    // no finger state can be determined.
                    let _ = writeln!(
                        narf_console::Writer,
                        "  smbus-rmi-pump: F$11 frame too short to parse ({:?}); frame dropped",
                        e
                    );
                    return Ok(0);
                }
            }
        }
    }
    // Buttons-only ATTN (or an F$01-only status change with a
    // coincident button bit): pump the button state with no
    // contacts rather than dropping the frame. A rel-only
    // sensor takes the relative pump so the button stays
    // owned by one pump (issue #2788).
    if sources & probe.source_mask_for(F30_GPIO_LED) != 0 {
        if probe.f11_report_rel() {
            return Ok(state.pump_rel(node, &[], btn_left));
        }
        return Ok(state.pump_contacts(node, &[], buttons, probe.sensor_bounds()));
    }
    Ok(0)
}

/// F$01 bring-up for the pump: run the whole per-function
/// config (issue #2776) — the F$01 control byte
/// (read-modify-write, sleep normal, `CONFIGURED`), the F$01
/// IRQ-enable mask, and the F$11/F$12/F$30 control
/// write-backs — so the silicon asserts ATTN for the sources
/// the pump dispatches on. See the module docs; a failure is
/// logged by the caller, not fatal. Delegates to the shared
/// [`configure_functions`].
pub(crate) fn f01_bringup(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<bool, TransportError> {
    configure_functions(transport, probe)
}

/// F$01 status check at pump bring-up (issue #2774): read the
/// device-status byte before the CONFIGURED write. When the
/// device reports a reset, put it in a known state with an
/// explicit reset command (Linux `rmi_initial_reset`,
/// `rmi_driver.c:837`) and drop the host-side transport state
/// the reset flushed; returns `Ok(true)` so the caller can
/// sleep `RMI_DEFAULT_RESET_DELAY_MS` before the CONFIGURED
/// write. `Ok(false)` when the device reports no reset — the
/// normal path, unchanged from before.
pub(crate) fn check_f01_reset_at_bringup(
    transport: &mut dyn Rmi4Transport,
    probe: &Rmi4DeviceProbe,
) -> Result<bool, TransportError> {
    let status = read_f01_status(transport, probe)?;
    if !status.reset_detected() {
        return Ok(false);
    }
    let _ = writeln!(
        narf_console::Writer,
        "  smbus-rmi-pump: device reset at bring-up (status code {}); resetting",
        status.status_code,
    );
    issue_f01_reset(transport, probe)?;
    transport.reset_transport();
    Ok(true)
}

// ── Pump task + bind ───────────────────────────────────────────────

/// Run one synchronous transaction set against the shared SMBus
/// controller, rebuilding the transport from pump-carried
/// session state and writing the state back afterwards. Returns
/// `None` when no controller is registered. The closure runs
/// synchronously inside `with_controller`, so the controller
/// lock is never held across an await.
fn with_smbus_rmi<F, R>(state: &mut SmbusRmiSessionState, f: F) -> Option<R>
where
    F: FnOnce(&mut SmbusRmiTransport<&narf_drivers_platform::smbus::Smbus>) -> R,
{
    narf_drivers_platform::smbus::with_controller(|c| {
        let mut t =
            SmbusRmiTransport::from_state(c, SMBUS_RMI_DEFAULT_ADDR, core::mem::take(state));
        let r = f(&mut t);
        *state = t.into_state();
        r
    })
}

/// Retains the GPIO registration for this pump's lifetime.
#[derive(Debug)]
struct AttnIrqLine {
    controller: Arc<dyn narf_drivers_gpio::GpioController>,
    pin: u16,
}
impl Drop for AttnIrqLine {
    fn drop(&mut self) {
        self.controller.unregister_irq(self.pin);
    }
}

/// Per-device pump future. Owns the probe, the session state,
/// and the evdev node. Loops forever — exits only if the SMBus
/// controller goes away.
async fn pump_task(
    probe: Rmi4DeviceProbe,
    mut session_state: SmbusRmiSessionState,
    node: Arc<DeviceNode>,
    mut irq_line: Option<AttnIrqLine>,
) {
    // F$01 status first: a device that reset before the pump
    // started reports it here (issue #2774); give it its reset
    // delay before the CONFIGURED write, or the write lands
    // while the silicon is still re-initialising. A failed
    // status read is logged, not fatal — bring-up proceeds as
    // before.
    let reset_at_bringup = match with_smbus_rmi(&mut session_state, |t| {
        check_f01_reset_at_bringup(t, &probe)
    }) {
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "  smbus-rmi-pump: controller gone before bring-up; pump exiting",
            );
            return;
        }
        Some(Ok(reset)) => reset,
        Some(Err(e)) => {
            let _ = writeln!(
                narf_console::Writer,
                "  smbus-rmi-pump: F$01 status read failed ({:?}); bringing up anyway",
                e
            );
            false
        }
    };
    if reset_at_bringup {
        narf_time::sleep_ms(RMI_DEFAULT_RESET_DELAY_MS).await;
    }

    // F$01 bring-up next: run the whole per-function config
    // (issue #2776) so the device is configured + awake and
    // asserts ATTN for the serviced sources. A failure is
    // logged, not fatal.
    match with_smbus_rmi(&mut session_state, |t| f01_bringup(t, &probe)) {
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "  smbus-rmi-pump: controller gone before bring-up; pump exiting",
            );
            return;
        }
        Some(Ok(stale_sleep)) => {
            if stale_sleep {
                let _ = writeln!(
                    narf_console::Writer,
                    "  smbus-rmi-pump: WARNING: Non-zero sleep mode found. Clearing...",
                );
            }
        }
        Some(Err(e)) => {
            let _ = writeln!(
                narf_console::Writer,
                "  smbus-rmi-pump: F$01 bring-up failed ({:?}); pumping anyway",
                e
            );
        }
    }

    // Slot table sized to the advertised object/finger count
    // (issue #2787): the old fixed 10-slot table silently
    // dropped contacts past the 10th on >10-object parts.
    let mut pump_state = Rmi4PumpState::new_with_slots(probe.sensor_slots());
    let mut consec_errors: u32 = 0;
    loop {
        // Service first, then wait: the line may already be
        // asserted when the pump spawns (finger down at boot,
        // or a level-triggered line high before registration),
        // and a wait-first loop would sit on it until the next
        // edge.
        match with_smbus_rmi(&mut session_state, |t| {
            service_attn(t, &probe, &mut pump_state, Some(node.as_ref()))
        }) {
            None => {
                // Teardown (issue #2774): the transport is
                // gone — release every tracked contact so
                // userspace does not keep a ghost finger down
                // forever. A rel-only sensor tracks no contacts;
                // release just its button (issue #2788). The GPIO
                // registration drops with `irq_line` on return.
                let released = if probe.f11_report_rel() {
                    pump_state.release_rel(Some(node.as_ref()))
                } else {
                    pump_state.release_all(Some(node.as_ref()), probe.sensor_bounds())
                };
                let _ = writeln!(
                    narf_console::Writer,
                    "  smbus-rmi-pump: controller gone ({} release events); pump exiting",
                    released,
                );
                return;
            }
            Some(Err(e)) => {
                consec_errors += 1;
                if consec_errors == 1 || consec_errors % 512 == 0 {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  smbus-rmi-pump: ATTN service failed ({:?}; {} consecutive)",
                        e,
                        consec_errors
                    );
                }
            }
            Some(Ok(_)) => {
                consec_errors = 0;
            }
        }

        if let Some(line) = irq_line.as_ref() {
            if line.controller.rearm_irq(line.pin).is_err() {
                // Drop the registration and continue with coordinated polling.
                irq_line = None;
                continue;
            }
            // Sleep until the ISR signals, as the i2c-hid pump does. An
            // attention that arrived since the last pass ends it at once.
            ATTN_WAKE.wait().await;
        } else {
            // Coordinated poll: one F$01 status-register read
            // per tick through the shared controller (see the
            // module docs); full report reads only when an
            // enabled source fires.
            narf_time::sleep_ms(SMBUS_RMI_POLL_INTERVAL_MS).await;
        }
    }
}

/// Outcome of [`bind_and_spawn`], for the initcall result.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AttnBindOutcome {
    /// Pump spawned with a routed ATTN IRQ.
    BoundIrq,
    /// Pump spawned on the coordinated-poll fallback.
    BoundPolled,
    /// No SMBus RMI4 touchpad answered — nothing to pump.
    NotPresent,
}

/// Bind the ATTN pump: re-probe the SMBus RMI4 transport
/// (capturing probe + session state together), route the ATTN
/// GPIO from the touchpad's ACPI `GpioInt` when one resolves,
/// register the evdev node, and spawn the pump task.
///
/// Runs at Stage::Late — after the Stage::Device GPIO
/// controller probes and the `smbus-rmi-probe` initcall, so
/// the registry lookup and the controller borrow both have
/// something to find. `NotPresent` when no touchpad answers;
/// a missing or unregistrable ATTN line degrades to the
/// coordinated poll, never to a silent bind.
pub fn bind_and_spawn() -> AttnBindOutcome {
    let Some((probe, session_state)) = probe_smbus_rmi_with_state() else {
        return AttnBindOutcome::NotPresent;
    };

    let attn = resolve_attn_gpio();
    let mut irq_line = None;
    match &attn {
        Some(g) => match narf_drivers_gpio::registry::find(&g.gpio_path) {
            Some(gpio) => match gpio.register_irq(g.pin, g.pull, g.cfg, on_smbus_rmi_attn) {
                Ok(()) => {
                    irq_line = Some(AttnIrqLine {
                        controller: gpio,
                        pin: g.pin,
                    });
                    let _ = writeln!(
                        narf_console::Writer,
                        "  smbus-rmi-attn: {} → gpio={}:{} (irq)",
                        g.acpi_path,
                        g.gpio_path,
                        g.pin
                    );
                }
                Err(e) => {
                    let _ = writeln!(
                        narf_console::Writer,
                        "  smbus-rmi-attn: {}: GPIO register_irq failed ({:?}); polling",
                        g.acpi_path,
                        e
                    );
                }
            },
            None => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  smbus-rmi-attn: {}: GPIO controller {} not registered; polling",
                    g.acpi_path,
                    g.gpio_path
                );
            }
        },
        None => {
            let _ = writeln!(
                narf_console::Writer,
                "  smbus-rmi-attn: no ATTN GpioInt in ACPI; polling",
            );
        }
    }

    // Evdev identity: the ACPI _HID when the node resolved,
    // else the transport name. The product id is synthetic —
    // the SMBus path has no enumerable product id (same
    // precedent as the i8042 driver's 0x0001/0x0002 products);
    // the vendor is the in-tree Synaptics VID.
    let (name, phys) = match &attn {
        Some(g) => {
            let leaf = g
                .acpi_path
                .trim_end_matches('\\')
                .rsplit(['\\', '.'])
                .next()
                .unwrap_or("smbus");
            (
                format!("{} SMBus RMI4 Touchpad", g.acpi_hid),
                format!("smbus-{leaf}/input0"),
            )
        }
        None => (
            String::from("Synaptics SMBus RMI4 Touchpad"),
            String::from("smbus-2c/input0"),
        ),
    };
    let mut identity = DeviceCaps::new();
    identity.set_identity(
        &name,
        &phys,
        "",
        InputId::new(bus::I2C, USB_VENDOR_ID_SYNAPTICS, 0x0001, 0),
    );
    let caps = build_rmi_caps(&probe, &identity);
    let (_id, node) = ROUTER.register_device(caps);
    let irq_wired = irq_line.is_some();
    let _ = writeln!(
        narf_console::Writer,
        "  smbus-rmi-attn: pump spawned ({})",
        if irq_wired { "irq" } else { "polled" }
    );
    // Record for the system-PM hook (#2775) before the pump
    // takes ownership; register the hook once.
    *PM_DEVICE.lock() = Some((probe.clone(), session_state.clone(), false));
    register_rmi_pm();
    // Declared DRIVER_3 (#4011 S4): the evdev node was registered
    // above and the probe/session built before this spawn, in
    // FRAME; the pump services its own device over SMBus, rearms
    // its ATTN line, and reports contacts by value into the
    // node's preallocated rings. Its pump state is allocated in
    // scope and only the pump touches it. No registration, AML,
    // or cross-domain callback runs here (the power core calls the
    // hook above in the same domain).
    narf_scheduler::spawn_stackful_in_domain(
        pump_task(probe, session_state, node, irq_line),
        narf_lib::id::DomainId::DRIVER_3,
    );
    if irq_wired {
        AttnBindOutcome::BoundIrq
    } else {
        AttnBindOutcome::BoundPolled
    }
}

/// Bound device snapshot for system PM (#2775):
/// (probe, session state, saved NOSLEEP).
static PM_DEVICE: narf_lib::sync::IrqSafeSpinLock<
    Option<(Rmi4DeviceProbe, SmbusRmiSessionState, bool)>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

static PM_HOOK_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Register the RMI system-PM hook once (#2775): suspend
/// sleeps the device via `rmi4_core::suspend_device`,
/// resume re-awakens + rezeroes via `resume_device`.
fn register_rmi_pm() {
    if PM_HOOK_REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_power::system_pm::register_async_system_pm(
        "rmi4-smbus",
        narf_lib::sync::shared_arc(RmiSystemPm),
    );
}

#[derive(Debug)]
struct RmiSystemPm;

impl narf_power::system_pm::AsyncSystemPm for RmiSystemPm {
    fn domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }

    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async move {
            let snapshot = PM_DEVICE.lock().clone();
            if let Some((probe, mut session, _)) = snapshot {
                let result = with_smbus_rmi(&mut session, |t| {
                    crate::rmi4_core::suspend_device(
                        t,
                        &probe,
                        crate::rmi_suspend_plan::SuspendInputs {
                            transport: crate::rmi_suspend_plan::RmiTransport::Smbus,
                            flavour: crate::rmi_suspend_plan::SuspendFlavour::System,
                            wake_requested: false,
                            wake_capable: false,
                            current_nosleep: probe.platform.f01.nosleep_mode.is_some(),
                            has_irq: true,
                        },
                    )
                });
                if let Some(Ok(state)) = result {
                    if let Some(slot) = PM_DEVICE.lock().as_mut() {
                        slot.1 = session;
                        slot.2 = state.saved_nosleep;
                    }
                }
            }
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async move {
            let snapshot = PM_DEVICE.lock().clone();
            if let Some((probe, mut session, saved_nosleep)) = snapshot {
                let _ = with_smbus_rmi(&mut session, |t| {
                    crate::rmi4_core::resume_device(
                        t,
                        &probe,
                        crate::rmi_resume_plan::ResumeInputs {
                            transport: crate::rmi_resume_plan::RmiTransport::Smbus,
                            flavour: crate::rmi_resume_plan::SuspendFlavour::System,
                            saved_nosleep,
                            wake_armed: false,
                            has_irq: true,
                            has_f11: probe.f11.is_some(),
                            has_f12: probe.f12.is_some(),
                            rezero_wait_ms: 0,
                        },
                    )
                });
                if let Some(slot) = PM_DEVICE.lock().as_mut() {
                    slot.1 = session;
                }
            }
            Ok(())
        })
    }
}

/// Stage::Late initcall — see [`bind_and_spawn`]. The 3 s
/// budget covers the AML namespace walk + `_CRS` evaluations
/// in [`resolve_attn_gpio`] (the i2c-hid bind pass budgets the
/// same).
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register_with_budget(
        Stage::Late,
        "smbus-rmi-attn",
        || match bind_and_spawn() {
            AttnBindOutcome::BoundIrq | AttnBindOutcome::BoundPolled => InitResult::Ok,
            AttnBindOutcome::NotPresent => InitResult::NotPresent,
        },
        3000,
    );
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, Waker};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The pump sleeps until the attention line fires, and one that fired
    /// before the wait is not lost.
    fn smoke_smbus_rmi_attention_ends_the_wait() -> TestResult {
        let _ = ATTN_WAKE.take_pending();
        let mut cx = Context::from_waker(Waker::noop());
        let mut waiting = ATTN_WAKE.wait();
        if Pin::new(&mut waiting).poll(&mut cx) != Poll::Pending {
            return TestResult::Fail("the pump did not sleep on a quiet line");
        }
        on_smbus_rmi_attn(0);
        if Pin::new(&mut waiting).poll(&mut cx) != Poll::Ready(()) {
            return TestResult::Fail("an attention did not end the wait");
        }
        on_smbus_rmi_attn(0);
        if Pin::new(&mut ATTN_WAKE.wait()).poll(&mut cx) != Poll::Ready(()) {
            return TestResult::Fail("an attention before the wait was lost");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/input/smbus-rmi",
        smoke_smbus_rmi_attention_ends_the_wait
    );
}
