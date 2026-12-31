// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! In-kernel smokes for the module USB datapath (`module_datapath.rs`).
//!
//! None of these load module text: contexts are minted with
//! `__open_for_test` under owner ids no loaded module can have, and every
//! request carries no completion callback, so the module call gate is never
//! entered. The end-to-end proof with real module text driving a real
//! device is `cargo narf smoke ftdi-module-serial-smoke`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::module_usb::{self, Completion};
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::class_registry::module_usb_token;
use crate::usb_power::DriverPm;
use crate::xhci::EndpointKind;

/// Owner ids far outside the module id space.
const OWNER: u64 = 0xD47A_0000_0000_0001;
const OTHER: u64 = 0xD47A_0000_0000_0002;

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EAGAIN: i32 = -11;
const EBUSY: i32 = -16;
const ENOBUFS: i32 = -105;

const NONE: Completion = Completion {
    callback: None,
    cookie: 0,
};

/// Configuration descriptor: one vendor interface with bulk IN 0x81
/// (64 B), bulk OUT 0x02 (64 B), interrupt IN 0x83 (8 B, bInterval 10),
/// and an isochronous IN 0x84.
const CONFIG: [u8; 46] = [
    9, 0x02, 46, 0, 1, 1, 0, 0x80, 50, // configuration
    9, 0x04, 0, 0, 4, 0xFF, 0xFF, 0xFF, 0, // interface 0
    7, 0x05, 0x81, 0x02, 64, 0, 0, // bulk IN
    7, 0x05, 0x02, 0x02, 64, 0, 0, // bulk OUT
    7, 0x05, 0x83, 0x03, 8, 0, 10, // interrupt IN
    7, 0x05, 0x84, 0x01, 0, 2, 1, // isochronous IN
];

fn smoke_module_datapath_endpoint_from_config() -> TestResult {
    use super::endpoint_from_config;
    let Ok(bulk_in) = endpoint_from_config(&CONFIG, 0x81) else {
        return TestResult::Fail("bulk IN endpoint not found");
    };
    let Ok(bulk_out) = endpoint_from_config(&CONFIG, 0x02) else {
        return TestResult::Fail("bulk OUT endpoint not found");
    };
    let Ok(intr) = endpoint_from_config(&CONFIG, 0x83) else {
        return TestResult::Fail("interrupt IN endpoint not found");
    };
    if bulk_in.kind != EndpointKind::BulkIn
        || bulk_out.kind != EndpointKind::BulkOut
        || intr.kind != EndpointKind::InterruptIn
    {
        return TestResult::Fail("endpoint kinds not taken from bmAttributes + direction");
    }
    if bulk_in.max_packet != 64
        || intr.max_packet != 8
        || intr.interval != 10
        || bulk_in.interval != 0
    {
        return TestResult::Fail("packet size / interval not taken from the descriptor");
    }
    // Isochronous endpoints are reached only through `set_interface`
    // (`endpoints_for_alt`), never by bare address; an address the
    // descriptor does not name is not configurable.
    if endpoint_from_config(&CONFIG, 0x84) != Err(-95)
        || endpoint_from_config(&CONFIG, 0x85) != Err(EINVAL)
    {
        return TestResult::Fail("isochronous or unknown endpoint was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_endpoint_from_config
);

fn smoke_module_datapath_rejects_unknown_context() -> TestResult {
    crate::class_registry::install_module_host();
    let token = module_usb_token(0xEE, 0xEE);
    let mut buf = [0u8; 8];
    // Argument validation in the bus layer runs before any context lookup.
    if module_usb::transfer(OWNER, token, 0x00, &[], 8, NONE) != Err(EINVAL)
        || module_usb::transfer(OWNER, token, 0x81, &[], 0, NONE) != Err(EINVAL)
        || module_usb::transfer(OWNER, token, 0x81, &[], module_usb::MAX_INTERVAL + 1, NONE)
            != Err(EINVAL)
        || module_usb::transfer(OWNER, token, 0x02, &[], module_usb::MAX_TRANSFER + 1, NONE)
            != Err(EINVAL)
        || module_usb::configure(OWNER, token, &[], NONE) != Err(EINVAL)
    {
        return TestResult::Fail("malformed datapath request reached the USB stack");
    }
    // A token with no context minted for this owner is -ENODEV everywhere.
    let (status, _) = module_usb::config_descriptor(OWNER, token, &mut buf);
    if status != ENODEV
        || module_usb::control(OWNER, token, [0x80, 6, 0, 1, 0, 0, 18, 0], &[], NONE) != Err(ENODEV)
        || module_usb::transfer(OWNER, token, 0x81, &[], 8, NONE) != Err(ENODEV)
        || module_usb::configure(OWNER, token, &[0x81], NONE) != Err(ENODEV)
        || module_usb::poll(OWNER, token, 1, &mut buf).0 != ENODEV
        || module_usb::cancel(OWNER, token, 1) != ENODEV
        || module_usb::serial_register(OWNER, token, 1, NONE) != Err(ENODEV)
    {
        return TestResult::Fail("datapath call succeeded without a probe context");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_rejects_unknown_context
);

/// First addressed device on any controller (the kernel-test VM's QEMU
/// keyboard), for smokes that need a real `USBDevice`.
fn first_device() -> Option<crate::device::USBDevice> {
    crate::device::enumerate().into_iter().next()
}

fn smoke_module_datapath_context_isolation_and_serial_node() -> TestResult {
    crate::class_registry::install_module_host();
    let Some(device) = first_device() else {
        return TestResult::Skip("no addressed USB device in this VM");
    };
    // A token no real slot uses, so the live device's own binding is untouched.
    let token = module_usb_token(0xEF, 0xEF);
    if !super::__open_for_test(OWNER, token, Arc::new(device), &CONFIG) {
        return TestResult::Fail("could not mint a test context");
    }
    let result = (|| {
        // Descriptor copy: short buffer reports the size, full buffer copies.
        let mut small = [0u8; 8];
        if module_usb::config_descriptor(OWNER, token, &mut small) != (ENOBUFS, CONFIG.len()) {
            return TestResult::Fail("short descriptor buffer did not report the length");
        }
        let mut full = [0u8; 64];
        if module_usb::config_descriptor(OWNER, token, &mut full) != (0, CONFIG.len())
            || full[..CONFIG.len()] != CONFIG
        {
            return TestResult::Fail("configuration descriptor copy mismatch");
        }
        // Another owner cannot use this owner's token.
        if module_usb::config_descriptor(OTHER, token, &mut full).0 != ENODEV
            || module_usb::serial_register(OTHER, token, 1, NONE) != Err(ENODEV)
        {
            return TestResult::Fail("a second owner reached another owner's context");
        }
        // Transfers need a configured endpoint; SET_ADDRESS is refused.
        if module_usb::transfer(OWNER, token, 0x81, &[], 64, NONE) != Err(EINVAL) {
            return TestResult::Fail("transfer on an unconfigured endpoint accepted");
        }
        if module_usb::control(OWNER, token, [0x00, 0x05, 9, 0, 0, 0, 0, 0], &[], NONE)
            != Err(EINVAL)
        {
            return TestResult::Fail("SET_ADDRESS from a module was accepted");
        }
        // The module-backed serial node: TX is what writers queued; RX
        // reaches readers; one node per context; bad family rejected.
        if module_usb::serial_register(OWNER, token, 9, NONE) != Err(EINVAL) {
            return TestResult::Fail("unknown serial family accepted");
        }
        let Ok(port) = module_usb::serial_register(OWNER, token, 1, NONE) else {
            return TestResult::Fail("serial node registration failed");
        };
        if module_usb::serial_register(OWNER, token, 1, NONE) != Err(EBUSY) {
            return TestResult::Fail("second serial node for one context accepted");
        }
        let Some(node) = crate::serial::devfs_bridge::get_port(port as usize) else {
            return TestResult::Fail("serial node not published");
        };
        if node.lock().driver_name() != "ftdi_sio" {
            return TestResult::Fail("serial node family not recorded");
        }
        node.lock().tx.push(b"tx-bytes");
        let mut out = [0u8; 16];
        if module_usb::serial_tx(OWNER, token, port, &mut out) != Ok(8) || &out[..8] != b"tx-bytes"
        {
            return TestResult::Fail("queued TX bytes did not reach the module");
        }
        if module_usb::serial_rx(OWNER, token, port, b"rx") != Ok(2) {
            return TestResult::Fail("RX bytes not accepted");
        }
        let mut read = [0u8; 4];
        if node.lock().rx.pop(&mut read) != 2 || &read[..2] != b"rx" {
            return TestResult::Fail("RX bytes did not reach the node's readers");
        }
        if module_usb::serial_tx(OWNER, token, port + 1, &mut out) != Err(EINVAL) {
            return TestResult::Fail("a module reached a serial node it does not own");
        }
        // Retiring the context withdraws the node and every later call.
        super::__retire_for_test(token);
        if crate::serial::devfs_bridge::get_port(port as usize).is_some() {
            return TestResult::Fail("retired context left its serial node published");
        }
        if module_usb::serial_tx(OWNER, token, port, &mut out) != Err(ENODEV) {
            return TestResult::Fail("serial call succeeded after retirement");
        }
        TestResult::Pass
    })();
    super::__retire_for_test(token);
    result
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_context_isolation_and_serial_node
);

extern "C" fn no_probe(_token: u64, _reserved: u64) -> i32 {
    ENODEV
}

/// Only a driver that said so goes on after a reset, and it hears of the reset
/// once. An alternate setting is lost with the reset, so its driver starts over.
fn smoke_module_datapath_reset_resume() -> TestResult {
    crate::class_registry::install_module_host();
    let Some(device) = first_device() else {
        return TestResult::Skip("no addressed USB device in this VM");
    };
    let token = module_usb_token(0xEF, 0xEE);
    if !super::__open_for_test(OWNER, token, Arc::new(device), &CONFIG) {
        return TestResult::Fail("could not mint a test context");
    }
    let result = reset_resume(token);
    super::__retire_for_test(token);
    module_usb::unregister_module_usb_drivers(OWNER);
    match result {
        Ok(()) if super::reset_resumes(token) => TestResult::Fail("a gone device goes on"),
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_reset_resume
);

fn reset_resume(token: u64) -> Result<(), &'static str> {
    let register = |flags| {
        let m = module_usb::ModuleUsbMatch::from_flags(flags, 0xFFFD, 0xFFFC, 0, 0, 0);
        // SAFETY: `no_probe` is a valid `ModuleProbeFn` for the program's
        // lifetime.
        m.is_ok_and(|m| unsafe {
            module_usb::register_module_usb_driver(OWNER, "smoke-usb-reset", m, no_probe as usize)
                == 0
        })
    };
    if !register(module_usb::MATCH_VENDOR_PRODUCT) || super::reset_resumes(token) {
        return Err("a driver without reset_resume goes on");
    }
    if !register(module_usb::MATCH_VENDOR_PRODUCT | module_usb::DRIVER_RESET_RESUME)
        || !super::reset_resumes(token)
    {
        return Err("a driver with reset_resume does not go on");
    }
    // Nothing is configured, so this sends nothing to the device.
    if module_usb::take_reset(OWNER, token)
        || narf_scheduler::block_on(super::reset_resume(token)).is_err()
        || module_usb::take_reset(OTHER, token)
        || !module_usb::take_reset(OWNER, token)
        || module_usb::take_reset(OWNER, token)
    {
        return Err("the driver did not hear of the reset once");
    }
    if let Ok(ctx) = super::find(&mut super::CONTEXTS.lock(), OWNER, token) {
        ctx.alt_settings.push((0, 1, Vec::new()));
    }
    if super::reset_resumes(token) {
        return Err("a driver goes on without its alternate setting");
    }
    Ok(())
}

/// A module's device may autosuspend if its driver supports that, nobody holds
/// a reference and no request is pending.
fn smoke_module_datapath_runtime_pm() -> TestResult {
    crate::class_registry::install_module_host();
    let Some(device) = first_device() else {
        return TestResult::Skip("no addressed USB device in this VM");
    };
    let token = module_usb_token(0xEF, 0xED);
    if !super::__open_for_test(OWNER, token, Arc::new(device), &CONFIG) {
        return TestResult::Fail("could not mint a test context");
    }
    let result = runtime_pm(token);
    super::__retire_for_test(token);
    module_usb::unregister_module_usb_drivers(OWNER);
    match result {
        Ok(()) if super::autosuspend(token) != DriverPm::ACTIVE => {
            TestResult::Fail("a gone device may suspend")
        }
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_runtime_pm
);

fn runtime_pm(token: u64) -> Result<(), &'static str> {
    let register = |flags| {
        let flags = flags | module_usb::MATCH_VENDOR_PRODUCT;
        let m = module_usb::ModuleUsbMatch::from_flags(flags, 0xFFFD, 0xFFFB, 0, 0, 0);
        // SAFETY: `no_probe` is a valid `ModuleProbeFn` for the program's
        // lifetime.
        m.is_ok_and(|m| unsafe {
            module_usb::register_module_usb_driver(OWNER, "smoke-usb-pm", m, no_probe as usize) == 0
        })
    };
    if !register(0) || super::autosuspend(token) != DriverPm::ACTIVE {
        return Err("a driver without autosuspend lets its device suspend");
    }
    let flags = module_usb::DRIVER_SUPPORTS_AUTOSUSPEND | module_usb::DRIVER_RESET_RESUME;
    if !register(flags) {
        return Err("registration failed");
    }
    let idle = DriverPm {
        idle: true,
        needs_remote_wakeup: false,
        reset_resume: true,
    };
    let is = |idle: DriverPm| super::autosuspend(token) == idle;
    if !is(idle) {
        return Err("an idle device may not suspend");
    }
    // Two users. The device is not suspended, so nobody has to wake it.
    if module_usb::autopm_get_now(OWNER, token) != 0
        || module_usb::autopm_get_now(OWNER, token) != 0
        || module_usb::autopm_get_now(OTHER, token) != ENODEV
        || module_usb::autopm_put(OWNER, token) != 0
        || is(idle)
    {
        return Err("a device in use may suspend");
    }
    if module_usb::autopm_put(OWNER, token) != 0 || !is(idle) {
        return Err("a device that nobody uses any more may not suspend");
    }
    if module_usb::autopm_put(OWNER, token) != EINVAL {
        return Err("the count of users went below zero");
    }
    if module_usb::needs_remote_wakeup(OWNER, token, true) != 0
        || !is(DriverPm {
            needs_remote_wakeup: true,
            ..idle
        })
    {
        return Err("the wish for a wakeup got lost");
    }
    let _ = module_usb::needs_remote_wakeup(OWNER, token, false);
    // The user hears once that the device was reset.
    let push = |state| {
        if let Ok(ctx) = super::find(&mut super::CONTEXTS.lock(), OWNER, token) {
            ctx.reset = true;
            ctx.urbs.push(super::Urb {
                id: 0,
                endpoint: 0,
                state: super::State::Pending(state),
                done: NONE,
            });
        }
    };
    let pop = || {
        if let Ok(ctx) = super::find(&mut super::CONTEXTS.lock(), OWNER, token) {
            ctx.urbs.clear();
        }
    };
    // The wait for the resume does not prevent the reset that belongs to it.
    push(super::Pending::Waking);
    let waking = is(idle);
    pop();
    push(super::Pending::Future);
    let busy = !super::autosuspend(token).idle && !super::reset_resumes(token);
    pop();
    if !waking || !busy {
        return Err("a pending request counts wrongly");
    }
    if module_usb::autopm_get_now(OWNER, token) != 1
        || module_usb::autopm_get_now(OWNER, token) != 0
    {
        return Err("the user did not hear of the reset once");
    }
    Ok(())
}

/// A control-IN request through the datapath: GET_DESCRIPTOR(DEVICE) runs
/// in a kernel task, reaches a terminal status, is pollable exactly once,
/// and a retired context drops a pending request instead of delivering it.
///
/// The kernel-test phase does not attach the VM's QEMU keyboard, so the
/// slots `enumerate` returns may be ones earlier smokes synthesised. When a
/// slot does answer a direct GET_DESCRIPTOR, that answer is the oracle and
/// the datapath must return it byte for byte; otherwise only the lifecycle
/// is checked. Real transfers against a real device are proven by
/// `cargo narf smoke ftdi-module-serial-smoke`.
fn smoke_module_datapath_control_request_lifecycle() -> TestResult {
    crate::class_registry::install_module_host();
    let devices = crate::device::enumerate();
    let live = devices.iter().take(16).find_map(|d| {
        narf_scheduler::block_on(d.get_device_descriptor())
            .ok()
            .filter(|desc| desc[0] == 18 && desc[1] == 0x01)
            .map(|desc| (d.clone(), desc))
    });
    let (device, expected) = match live {
        Some((d, desc)) => (d, Some(desc)),
        None => match devices.into_iter().next() {
            Some(d) => (d, None),
            None => return TestResult::Skip("no USB slot in this VM"),
        },
    };
    let token = module_usb_token(device.controller_id(), device.slot_id());
    // Keep the device's real binding: this context lives beside it under a
    // test owner, and EP0 control transfers are serialised per slot.
    if !super::__open_for_test(OWNER, token, Arc::new(device), &CONFIG) {
        return TestResult::Fail("could not mint a test context");
    }
    let result = (|| {
        let Ok(urb) = module_usb::control(OWNER, token, [0x80, 0x06, 0, 1, 0, 0, 18, 0], &[], NONE)
        else {
            return TestResult::Fail("GET_DESCRIPTOR submit failed");
        };
        if module_usb::cancel(OWNER, token, urb) != EBUSY {
            return TestResult::Fail("a control request reported itself cancellable");
        }
        let mut desc = [0u8; 18];
        let mut outcome = (EAGAIN, 0);
        let done = narf_scheduler::responsive_spin_until(
            || {
                let _ = narf_scheduler::poll_one_round();
                outcome = module_usb::poll(OWNER, token, urb, &mut desc);
                outcome.0 != EAGAIN
            },
            narf_time::Deadline::after_ms(2_000),
        );
        if !done {
            return TestResult::Fail("control request never completed");
        }
        // Terminal either way; byte-exact when a live device is the oracle.
        if expected.is_some_and(|expected| outcome != (0, 18) || desc != expected) {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  module-datapath smoke: GET_DESCRIPTOR status={} len={} desc[0..2]={:02x} {:02x}",
                outcome.0,
                outcome.1,
                desc[0],
                desc[1]
            );
            return TestResult::Fail("device descriptor not returned through the datapath");
        }
        // Consumed: the id is gone, not replayable.
        if module_usb::poll(OWNER, token, urb, &mut desc).0 != EINVAL
            || super::__urb_count_for_test(OWNER, token) != 0
        {
            return TestResult::Fail("a consumed request was still pollable");
        }
        // A pending request on a retired context is dropped, never delivered.
        let Ok(late) =
            module_usb::control(OWNER, token, [0x80, 0x06, 0, 1, 0, 0, 18, 0], &[], NONE)
        else {
            return TestResult::Fail("second GET_DESCRIPTOR submit failed");
        };
        super::__retire_for_test(token);
        for _ in 0..64 {
            let _ = narf_scheduler::poll_one_round();
        }
        if module_usb::poll(OWNER, token, late, &mut desc).0 != ENODEV
            || super::__context_count_for_test(OWNER) != 0
        {
            return TestResult::Fail("retired context still answered or survived");
        }
        TestResult::Pass
    })();
    super::__retire_for_test(token);
    result
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_control_request_lifecycle
);

/// Camera Terminal 1 without controls, and Output Terminal 3, which streams what
/// comes from it.
const UVC_MODULE_ENDS: [u8; 27] = [
    18, 0x24, 0x02, 1, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, // the camera
    9, 0x24, 0x03, 3, 0x01, 0x01, 0, 1, 0, // the output
];

/// A UVC camera as a module sees it: VC interface 0; VS interface 1 with
/// one YUY2 640x480 format, a zero-bandwidth alt 0, alt 1 isochronous IN
/// 0x81 at 512 bytes and alt 2 at 2 x 1024 bytes (high-bandwidth, mult
/// bits 12:11 = 1); and a vendor interface 2 whose alt 1 carries an
/// isochronous OUT endpoint, which modules cannot drive.
fn uvc_module_config() -> alloc::vec::Vec<u8> {
    let mut cfg = alloc::vec::Vec::new();
    cfg.extend_from_slice(&[9, 2, 0, 0, 3, 1, 0, 0x80, 50]);
    cfg.extend_from_slice(&[9, 4, 0, 0, 0, 0x0E, 0x01, 0x00, 0]);
    cfg.extend_from_slice(&[13, 0x24, 0x01, 0x00, 0x01, 13, 0, 0x40, 0x9C, 0x47, 0, 1, 1]);
    cfg.extend_from_slice(&UVC_MODULE_ENDS);
    cfg.extend_from_slice(&[9, 4, 1, 0, 0, 0x0E, 0x02, 0x00, 0]);
    cfg.extend_from_slice(&[14, 0x24, 0x01, 1, 71, 0, 0x81, 0, 3, 0, 0, 0, 1, 0]);
    cfg.extend_from_slice(&[27, 0x24, 0x04, 1, 1]);
    cfg.extend_from_slice(&crate::uvc::GUID_FORMAT_YUY2);
    cfg.extend_from_slice(&[16, 1, 0, 0, 0, 0]);
    cfg.extend_from_slice(&[30, 0x24, 0x05, 1, 0]);
    cfg.extend_from_slice(&640u16.to_le_bytes());
    cfg.extend_from_slice(&480u16.to_le_bytes());
    cfg.extend_from_slice(&0u32.to_le_bytes());
    cfg.extend_from_slice(&0u32.to_le_bytes());
    cfg.extend_from_slice(&614_400u32.to_le_bytes());
    cfg.extend_from_slice(&333_333u32.to_le_bytes());
    cfg.push(1);
    cfg.extend_from_slice(&333_333u32.to_le_bytes());
    cfg.extend_from_slice(&[9, 4, 1, 1, 1, 0x0E, 0x02, 0x00, 0]);
    cfg.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x02, 1]);
    cfg.extend_from_slice(&[9, 4, 1, 2, 1, 0x0E, 0x02, 0x00, 0]);
    cfg.extend_from_slice(&[7, 5, 0x81, 0x05, 0x00, 0x0C, 1]);
    cfg.extend_from_slice(&[9, 4, 2, 0, 0, 0xFF, 0x00, 0x00, 0]);
    cfg.extend_from_slice(&[9, 4, 2, 1, 1, 0xFF, 0x00, 0x00, 0]);
    cfg.extend_from_slice(&[7, 5, 0x02, 0x01, 0x40, 0x00, 1]);
    let total = cfg.len() as u16;
    cfg[2..4].copy_from_slice(&total.to_le_bytes());
    cfg
}

/// `set_interface` takes an alternate setting's endpoints from that
/// setting alone: the isochronous address repeats across alt 1 and alt 2
/// with different packet sizes, and the high-bandwidth multiplier survives
/// into the xHCI endpoint configuration (Linux keeps it in
/// `usb_endpoint_maxp_mult`).
fn smoke_module_datapath_endpoints_for_alt() -> TestResult {
    use super::endpoints_for_alt;
    let cfg = uvc_module_config();
    let alt0 = endpoints_for_alt(&cfg, 1, 0);
    let alt1 = endpoints_for_alt(&cfg, 1, 1);
    let alt2 = endpoints_for_alt(&cfg, 1, 2);
    if alt0.as_deref() != Ok(&[]) {
        return TestResult::Fail("zero-bandwidth alt 0 did not yield an empty endpoint set");
    }
    let (Ok(alt1), Ok(alt2)) = (alt1, alt2) else {
        return TestResult::Fail("streaming alternate setting not found");
    };
    let one = |eps: &[crate::xhci::EndpointConfig]| match eps {
        [ep] => Some(*ep),
        _ => None,
    };
    let (Some(a1), Some(a2)) = (one(&alt1), one(&alt2)) else {
        return TestResult::Fail("alternate setting did not yield exactly its one endpoint");
    };
    if a1.ep_addr != 0x81
        || a1.kind != EndpointKind::IsochIn
        || a1.max_packet != 0x0200
        || a1.interval != 1
        || a2.max_packet != 0x0C00
    {
        return TestResult::Fail("isochronous endpoint not taken from its own alternate setting");
    }
    if endpoints_for_alt(&cfg, 1, 3) != Err(EINVAL)
        || endpoints_for_alt(&cfg, 7, 0) != Err(EINVAL)
        || endpoints_for_alt(&cfg, 2, 1) != Err(-95)
    {
        return TestResult::Fail("missing setting or isochronous OUT endpoint was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_endpoints_for_alt
);

/// A stream whose interface has one setting is ended with a cleared halt, for which
/// the host controller starts the endpoint anew.
fn smoke_module_uvc_stream_of_one_setting() -> TestResult {
    use super::cleared_endpoint;
    use narf_drivers_video::uvc::negotiate::one_setting;
    let mut config = uvc_module_config();
    if one_setting(&config, 1) || one_setting(&config, 2) || one_setting(&config, 7) {
        return TestResult::Fail("interfaces with several settings or none taken for one");
    }
    config.extend_from_slice(&[9, 4, 3, 0, 1, 0x0E, 0x02, 0x00, 0]);
    config.extend_from_slice(&[7, 5, 0x83, 0x02, 0x00, 0x02, 0]);
    if !one_setting(&config, 0) || !one_setting(&config, 3) {
        return TestResult::Fail("an interface with one setting not told");
    }
    if cleared_endpoint(&[0x02, 1, 0, 0, 0x83, 0, 0, 0]) != Some(0x83) {
        return TestResult::Fail("CLEAR_FEATURE of ENDPOINT_HALT not told");
    }
    // SET_FEATURE, another feature, another recipient.
    let others = [
        [0x02, 3, 0, 0, 0x83, 0, 0, 0],
        [0x02, 1, 1, 0, 0x83, 0, 0, 0],
        [0x00, 1, 0, 0, 0x83, 0, 0, 0],
    ];
    if others.iter().any(|setup| cleared_endpoint(setup).is_some()) {
        return TestResult::Fail("another request taken for a cleared halt");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_uvc_stream_of_one_setting
);

/// A module-backed `/dev/video<N>`: the kernel builds its format table from
/// the probed descriptors, one node per context, the event callback is
/// required, frames reach the node, STREAMON fails when the module cannot be
/// entered (never a silent black stream), and retiring the context
/// withdraws the node.
fn smoke_module_datapath_video_node() -> TestResult {
    extern "C" fn event(_: u64) -> i32 {
        0
    }
    /// V4L2 `YUYV` fourcc.
    const YUYV: u32 = u32::from_le_bytes(*b"YUYV");
    crate::class_registry::install_module_host();
    let Some(device) = first_device() else {
        return TestResult::Skip("no addressed USB device in this VM");
    };
    let token = module_usb_token(0xED, 0xED);
    let cfg = uvc_module_config();
    if !super::__open_for_test(OWNER, token, Arc::new(device), &cfg) {
        return TestResult::Fail("could not mint a test context");
    }
    let ports_before = crate::module_video::__port_count_for_test();
    let result = (|| {
        let live = Completion {
            callback: Some(event),
            cookie: 7,
        };
        if module_usb::video_register(OWNER, token, 1, NONE) != Err(EINVAL)
            || module_usb::video_register(OWNER, token, 0, live) != Err(EINVAL)
            || module_usb::video_register(OTHER, token, 1, live) != Err(ENODEV)
        {
            return TestResult::Fail(
                "video node registered without an event, on the VC interface, or for another owner",
            );
        }
        let Ok(node) = module_usb::video_register(OWNER, token, 1, live) else {
            return TestResult::Fail("video node registration failed");
        };
        if module_usb::video_register(OWNER, token, 1, live) != Err(EBUSY) {
            return TestResult::Fail("second video node for one context accepted");
        }
        let Some(dev) = narf_drivers_video::devfs_bridge::get_device(node as usize) else {
            return TestResult::Fail("video node not published");
        };
        let advertised =
            dev.lock().formats.iter().any(|f| {
                f.fourcc == YUYV && f.sizes.iter().any(|s| s.width == 640 && s.height == 480)
            });
        if !advertised || !dev.lock().controls.is_empty() {
            return TestResult::Fail("node formats not built from the probed descriptors");
        }
        if module_usb::video_request(OWNER, token, node) != Err(EAGAIN)
            || module_usb::video_done(OWNER, token, node, 1, 0) != EINVAL
        {
            return TestResult::Fail("a request was pending before any STREAMON");
        }
        narf_drivers_video::v4l2_ioctl::__stream_for_test(&mut dev.lock());
        let info = module_usb::VideoFrameInfo {
            sequence: 7,
            timestamp: 1234,
            damaged: true,
            ended: false,
        };
        if module_usb::video_frame(OWNER, token, node, info, b"FRAME") != 0
            || module_usb::video_frame(OTHER, token, node, info, b"FRAME") != ENODEV
            || module_usb::video_frame(OWNER, token, node, info, &[]) != EINVAL
        {
            return TestResult::Fail("frame delivery ownership or bounds not enforced");
        }
        let header = |owner: u64, header: &[u8]| {
            module_usb::video_header(owner, token, node, 1234, 5, header)
        };
        if header(OWNER, &[3, 0x80, 0]) != 0
            || header(OTHER, &[3, 0x80, 0]) != ENODEV
            || header(OWNER, &[4, 0x80, 0]) != EINVAL
            || header(OWNER, &[2, 0x80]) != EINVAL
        {
            return TestResult::Fail("header delivery ownership or bounds not enforced");
        }
        let log = |owner: u64, named: bool, line: &str| {
            module_usb::video_log(owner, token, node, named, line)
        };
        let long = alloc::vec![b'x'; module_usb::MAX_VIDEO_LOG + 1];
        let long = core::str::from_utf8(&long).unwrap_or("");
        if log(OWNER, true, "a line of a module's camera") != 0
            || log(OTHER, true, "a line of another module") != ENODEV
            || log(OWNER, false, "") != EINVAL
            || log(OWNER, false, long) != EINVAL
        {
            return TestResult::Fail("a line for the log has an owner and a length");
        }
        let line = alloc::format!("uvcvideo: {}: a line of a module's camera", dev.lock().name);
        let log = narf_console::klog::snapshot();
        if !log.windows(line.len()).any(|part| part == line.as_bytes()) {
            return TestResult::Fail("the log does not have a line of the module");
        }
        let stats =
            |owner: u64| module_usb::video_stats(owner, token, node, &[1; module_usb::VIDEO_STATS]);
        if stats(OWNER) != 0 || stats(OTHER) != ENODEV {
            return TestResult::Fail("what a stream has come to is for its owner to tell");
        }
        let told = {
            let g = dev.lock();
            let buffer = g.buffers.first();
            buffer.map(|b| (b.sequence, b.timestamp_ns, g.sequence))
        };
        if told != Some((7, 1234, 8)) {
            return TestResult::Fail("a frame must keep the number and the time it has");
        }
        let taken = narf_drivers_video::v4l2_ioctl::__take_frame_for_test(&mut dev.lock());
        if taken != Some(b"FRAME".to_vec()) {
            return TestResult::Fail("delivered frame did not reach the node");
        }
        let ended = module_usb::VideoFrameInfo {
            ended: true,
            ..Default::default()
        };
        if module_usb::video_frame(OWNER, token, node, ended, b"FRAME") != EINVAL
            || module_usb::video_frame(OWNER, token, node, ended, &[]) != 0
            || !dev.lock().queue_error
        {
            return TestResult::Fail("the end of a stream must fail the queue");
        }
        // OWNER is no loaded module, so the call gate refuses to enter it and
        // the COMMIT never gets to the camera: STREAMON must fail, not succeed
        // with nothing streaming.
        let control = dev.lock().control;
        let start = crate::module_video::__start_for_test(node, control);
        let start = narf_scheduler::block_on(start);
        if start != Err(5) {
            return TestResult::Fail("STREAMON succeeded without the module answering");
        }
        super::__retire_for_test(token);
        if narf_drivers_video::devfs_bridge::get_device(node as usize).is_some()
            || crate::module_video::__port_count_for_test() != ports_before
        {
            return TestResult::Fail("retired context left its video node behind");
        }
        TestResult::Pass
    })();
    super::__retire_for_test(token);
    result
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_video_node
);

/// A device with several cameras: the module registers a node for each stream, and
/// each belongs to the camera that its interface is one of.
fn smoke_module_datapath_video_nodes_of_two_cameras() -> TestResult {
    extern "C" fn event(_: u64) -> i32 {
        0
    }
    crate::class_registry::install_module_host();
    let Some(device) = first_device() else {
        return TestResult::Skip("no addressed USB device in this VM");
    };
    let token = module_usb_token(0xED, 0xEC);
    let first = uvc_module_config();
    let of = |bytes: [u8; 4]| first.windows(4).position(|place| place == bytes);
    let (Some(stream), Some(end)) = (of([9, 4, 1, 0]), of([9, 4, 1, 1])) else {
        return TestResult::Fail("the camera should have a stream");
    };
    // The second one: interface 3 says that it streams from interface 4.
    let mut cfg = first.clone();
    cfg.extend([9, 4, 3, 0, 0, 0x0E, 0x01, 0x00, 0]);
    cfg.extend([13, 0x24, 1, 0, 1, 13, 0, 0, 0, 0, 0, 1, 4]);
    cfg.extend(UVC_MODULE_ENDS);
    let second = cfg.len();
    cfg.extend_from_slice(&first[stream..end]);
    cfg[second + 2] = 4;
    let total = (cfg.len() as u16).to_le_bytes();
    cfg[2..4].copy_from_slice(&total);
    if !super::__open_for_test(OWNER, token, Arc::new(device), &cfg) {
        return TestResult::Fail("could not mint a test context");
    }
    let live = Completion {
        callback: Some(event),
        cookie: 7,
    };
    let nodes = [1, 4].map(|iface| module_usb::video_register(OWNER, token, iface, live));
    let again = module_usb::video_register(OWNER, token, 4, live);
    let of_camera = |camera: u8| crate::module_video::nodes_of(OWNER, token, camera);
    let found = [0, 3].map(of_camera);
    super::__retire_for_test(token);
    let left = [0, 3].map(of_camera);
    let [Ok(one), Ok(other)] = nodes else {
        return TestResult::Fail("each stream should get a node");
    };
    if again != Err(EBUSY) {
        return TestResult::Fail("a stream has one node");
    }
    let (one, other) = (one as usize, other as usize);
    if one == other || found != [Some(alloc::vec![one]), Some(alloc::vec![other])] {
        return TestResult::Fail("a node should belong to its own camera");
    }
    let there = |node: usize| narf_drivers_video::devfs_bridge::get_device(node).is_some();
    if left != [None, None] || there(one) || there(other) {
        return TestResult::Fail("all nodes should go with the device");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_video_nodes_of_two_cameras
);

/// The module video node's control relay, with the test playing the module:
/// the kernel builds the node's controls (menus and booleans included) from
/// the camera's answers carried through `narf_usb_video_ctrl_request` /
/// `_ctrl_done`, a V4L2 set reaches the module as the camera's own value, a
/// refused transfer fails the ioctl, and the stream starts once the camera
/// is committed to it.
fn smoke_module_video_control_relay_and_start() -> TestResult {
    use crate::ioctl_fixture::{fixture_eno, fixture_ioc, FixtureCtx, FixtureEvents, FIXTURE_ARG};
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use narf_lib::sync::IrqSafeSpinLock;
    const POWER_LINE: u32 = 0x0098_0918;
    const AE_MODE: u32 = 0x009a_0901;
    const BRIGHTNESS: u32 = 0x0098_0900;
    /// The modelled camera: `(unit, selector) -> (len, min, max, res, def, cur)`.
    fn answer(unit: u32, selector: u32, request: u32, cur: &[i32; 3]) -> Option<(usize, i32)> {
        // Why the last request was refused: out of range.
        if (unit, selector, request) == (0x100, 0x02, 0x81) {
            return Some((1, 4));
        }
        let (slot, len, min, max, res, def) = match (unit, selector) {
            (2, 0x02) => (0, 2, -10, 10, 1, 0), // brightness
            (2, 0x05) => (1, 1, 0, 2, 1, 1),    // power line, UVC 1.1 items
            (1, 0x02) => (2, 1, 0, 0, 0x03, 2), // AE mode: manual + auto
            _ => return None,
        };
        let value = match request {
            0x85 => return Some((2, len as i32)), // GET_LEN
            0x82 => min,
            0x83 => max,
            0x84 => res,
            0x87 => def,
            0x81 => cur[slot],
            _ => return None,
        };
        Some((len, value))
    }
    /// SET_CUR requests the modelled camera saw, as `(unit, selector, value)`.
    type SetLog = Vec<(u32, u32, u32)>;
    /// Poll `fut` to completion, answering every relayed control request
    /// from the modelled camera. Returns the output and the SET_CUR
    /// requests seen as `(unit, selector, value)`; `None` if it never
    /// finishes.
    fn drive<F: Future>(node: u32, cur: &mut [i32; 3], fut: F) -> Option<(F::Output, SetLog)> {
        let mut fut = core::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        let mut sets = Vec::new();
        let deadline = narf_time::Deadline::after_ns(5_000_000_000);
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return Some((v, sets));
            }
            if let Ok([seq, request, selector, unit, len, data]) =
                crate::module_video::ctrl_request(0, 0, node)
            {
                if request == 0x01 {
                    sets.push((unit, selector, data));
                    let slot = match (unit, selector) {
                        (2, 0x02) => Some(0),
                        (2, 0x05) => Some(1),
                        (1, 0x02) => Some(2),
                        _ => None,
                    };
                    let status = match slot {
                        // The camera refuses brightness 7.
                        Some(0) if data == 7 => -32,
                        Some(i) => {
                            cur[i] = if len == 2 {
                                data as u16 as i16 as i32
                            } else {
                                data as i32
                            };
                            0
                        }
                        None => -32,
                    };
                    crate::module_video::ctrl_done(0, 0, node, seq, status, &[]);
                } else {
                    match answer(unit, selector, request, cur) {
                        Some((n, v)) if n as u32 <= len => {
                            let bytes = v.to_le_bytes();
                            crate::module_video::ctrl_done(0, 0, node, seq, 0, &bytes[..n]);
                        }
                        // An unmodelled control stalls.
                        _ => {
                            crate::module_video::ctrl_done(0, 0, node, seq, -32, &[]);
                        }
                    }
                }
            }
            if deadline.expired() {
                return None;
            }
        }
    }
    let node = crate::module_video::__register_for_test();
    let result = (|| {
        let Some(dev) = narf_drivers_video::devfs_bridge::get_device(node as usize) else {
            return TestResult::Fail("test node not published");
        };
        let mut cur = [3, 2, 2];
        // PU unit 2: brightness (D0) + power line (D10); CT unit 1: AE
        // mode (D1).
        let units = [(2, false, 0x401), (1, true, 0x02)].map(|(id, terminal, controls)| {
            crate::uvc_ctrl::ControlUnit {
                id,
                terminal,
                controls,
            }
        });
        if drive(
            node,
            &mut cur,
            crate::module_video::__install_controls_for_test(node, &units),
        )
        .is_none()
        {
            return TestResult::Fail("the control query never finished");
        }
        let listed: Vec<(u32, u32)> = dev
            .lock()
            .controls
            .iter()
            .map(|c| (c.id, c.ctrl_type))
            .collect();
        if listed != [(BRIGHTNESS, 1), (POWER_LINE, 3), (AE_MODE, 3)] {
            return TestResult::Fail("relayed answers must build the node's typed controls");
        }
        // The request `nr` (27 G_CTRL, 28 S_CTRL, 36 QUERYCTRL, 37 QUERYMENU) for control
        // `id`.
        let events: FixtureEvents = Arc::new(IrqSafeSpinLock::new(
            narf_drivers_video::v4l2_ioctl::FdEvents::new(),
        ));
        let ctx = FixtureCtx::new();
        let mut ask = |nr: u32, id: u32, value: i32| {
            ctx.put_u32(0, id);
            ctx.put_i32(4, value);
            let size = match nr {
                36 => 68,
                37 => 44,
                _ => 8,
            };
            let cmd = fixture_ioc(3, nr, size);
            let ioctl = narf_drivers_video::v4l2_ioctl::dispatch(
                dev.clone(),
                cmd,
                FIXTURE_ARG,
                &ctx,
                events.clone(),
            );
            let (ret, sets) = drive(node, &mut cur, ioctl)?;
            Some((ret.ok()?, ctx.get_i32(4), sets))
        };
        // The relay asks for the limits when a program does.
        for (id, limits) in [
            (BRIGHTNESS, [-10, 10]),
            (POWER_LINE, [0, 2]),
            (AE_MODE, [0, 3]),
        ] {
            if ask(36, id, 0).map(|(ret, ..)| ret) != Some(0)
                || [40, 44].map(|at| ctx.get_i32(at)) != limits
            {
                return TestResult::Fail("relayed answers must give the controls their limits");
            }
        }
        // Auto (bit D1) is item 0, manual (D0) item 1.
        let items = [0, 1, 2].map(|item| ask(37, AE_MODE, item).map(|(ret, ..)| ret));
        if items != [Some(0), Some(0), Some(fixture_eno(22))] {
            return TestResult::Fail("the menu must have the modes that the camera tells");
        }
        // Manual exposure goes to the module as the camera's bit D0.
        if ask(28, AE_MODE, 1) != Some((0, 1, alloc::vec![(1, 0x02, 1)])) {
            return TestResult::Fail("S_CTRL must reach the module as the camera's mode bit");
        }
        if ask(27, AE_MODE, 0) != Some((0, 1, Vec::new())) {
            return TestResult::Fail("G_CTRL must map the relayed mode bit back to the menu item");
        }
        if ask(27, BRIGHTNESS, 0) != Some((0, 3, Vec::new())) {
            return TestResult::Fail("G_CTRL brightness must come through the relay");
        }
        // A transfer the camera refuses fails the ioctl with what the camera
        // says of it, which it is asked for at the interface itself.
        if ask(28, BRIGHTNESS, 7).map(|(ret, ..)| ret) != Some(fixture_eno(34)) {
            return TestResult::Fail("a refused relayed SET_CUR must fail the ioctl");
        }
        // A control of an Extension Unit may be longer than PROBE.
        let long: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let send = crate::module_video::__unit_query_for_test(node, 0x01, 6, 4, long.clone());
        let mut send = core::pin::pin!(send);
        let mut cx = Context::from_waker(Waker::noop());
        let _ = send.as_mut().poll(&mut cx);
        let mut carried = alloc::vec![0u8; 300];
        let Ok([seq, 1, 4, 6, 300, _]) = crate::module_video::ctrl_request(0, 0, node) else {
            return TestResult::Fail("a long SET_CUR must reach the module");
        };
        if crate::module_video::ctrl_data(0, 0, node, seq, &mut carried) != Ok(())
            || carried != long
            || crate::module_video::ctrl_done(0, 0, node, seq, 0, &[]) != 0
            || narf_scheduler::block_on_spin(send) != Ok(long.clone())
        {
            return TestResult::Fail("a long SET_CUR must carry all of its bytes");
        }
        let read =
            crate::module_video::__unit_query_for_test(node, 0x81, 6, 4, alloc::vec![0; 300]);
        let mut read = core::pin::pin!(read);
        let _ = read.as_mut().poll(&mut cx);
        let Ok([seq, 0x81, 4, 6, 300, 0]) = crate::module_video::ctrl_request(0, 0, node) else {
            return TestResult::Fail("a long GET_CUR must reach the module");
        };
        if crate::module_video::ctrl_done(0, 0, node, seq, 0, &long) != 0
            || narf_scheduler::block_on_spin(read) != Ok(long)
        {
            return TestResult::Fail("a long answer must come back whole");
        }
        // Nothing waits once every request was answered.
        if crate::module_video::ctrl_request(0, 0, node) != Err(-11)
            || crate::module_video::ctrl_done(0, 0, node, 1, 0, &[]) != -22
        {
            return TestResult::Fail("an answered relay must leave nothing waiting");
        }
        // STREAMON commits the camera, over the VideoStreaming interface, to
        // its answer. Only then it asks the module to start.
        let mut control = dev.lock().control;
        control.frame_interval = 666_666;
        control.max_payload_transfer_size = 3072;
        control.max_video_frame_size = 614_400;
        let mut start = crate::module_video::__start_for_test(node, control);
        let mut cx = Context::from_waker(Waker::noop());
        let _ = start.as_mut().poll(&mut cx);
        let Ok([seq, request, selector, unit, len, first]) =
            crate::module_video::ctrl_request(0, 0, node)
        else {
            return TestResult::Fail("STREAMON sent no COMMIT");
        };
        let sent = control.encode_for(0x0100);
        let mut data = [0u8; 26];
        if [request, selector, unit, len] != [1, 2, 0, 26]
            || first.to_le_bytes() != sent[..4]
            || crate::module_video::ctrl_data(0, 0, node, seq, &mut data) != Ok(())
            || data != sent[..]
        {
            return TestResult::Fail("COMMIT must carry the camera's answer");
        }
        if crate::module_video::ctrl_data(0, 0, node, seq, &mut data[..25]) != Err(-22)
            || crate::module_video::ctrl_data(0, 0, node, seq + 1, &mut data) != Err(-22)
            || crate::module_video::request(0, 0, node) != Err(-11)
        {
            return TestResult::Fail("a payload must be read whole, and nothing starts before");
        }
        let _ = crate::module_video::ctrl_done(0, 0, node, seq, 0, &[]);
        let deadline = narf_time::Deadline::after_ns(5_000_000_000);
        let [seq, op, payload, frame] = loop {
            if let Ok(request) = crate::module_video::request(0, 0, node) {
                break request;
            }
            if deadline.expired() || start.as_mut().poll(&mut cx).is_ready() {
                return TestResult::Fail("STREAMON posted no start request");
            }
        };
        if op != crate::module_video::VIDEO_OP_START || (payload, frame) != (3072, 614_400) {
            return TestResult::Fail("the start request must carry the sizes of the stream");
        }
        let _ = crate::module_video::done(0, 0, node, seq, 0);
        // The driver polls with a 1 ms sleep, and the CPU that runs the
        // kernel tests has no timer started on x86_64: a halting `block_on`
        // would wait for an unrelated interrupt (as the HID keyboard smoke
        // in `tests.rs` notes).
        if narf_scheduler::block_on_spin(start) != Ok(()) {
            return TestResult::Fail("an answered start request must let STREAMON succeed");
        }
        TestResult::Pass
    })();
    crate::module_video::__retire_for_test(node);
    result
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_video_control_relay_and_start
);

/// The completion of a request waits for its turn while a poller or an
/// interrupt task of the module is in an upcall. The result is there before,
/// so that upcall can poll for it, and a device that goes meanwhile gets no
/// callback any more.
fn smoke_module_datapath_completion_takes_its_turn() -> TestResult {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    extern "C" fn completion(_cookie: u64) -> i32 {
        0
    }
    crate::class_registry::install_module_host();
    let Some(device) = first_device() else {
        return TestResult::Skip("no addressed USB device in this VM");
    };
    let token = module_usb_token(0xEF, 0xEE);
    if !super::__open_for_test(OWNER, token, Arc::new(device), &CONFIG) {
        return TestResult::Fail("could not mint a test context");
    }
    let result = (|| {
        let Ok(id) = super::next_urb_id() else {
            return TestResult::Fail("no request id");
        };
        if let Ok(ctx) = super::find(&mut super::CONTEXTS.lock(), OWNER, token) {
            ctx.urbs.push(super::Urb {
                id,
                endpoint: 0,
                state: super::State::Pending(super::Pending::Future),
                done: Completion {
                    callback: Some(completion),
                    cookie: 0,
                },
            });
        }
        let turn = narf_bus::driver_match::module_upcall_turn(OWNER);
        let Some(upcall) = turn.try_lock() else {
            return TestResult::Fail("the test module is in an upcall");
        };
        let mut cx = Context::from_waker(Waker::noop());
        let mut finish = alloc::boxed::Box::pin(super::finish(OWNER, token, id, 0, 0, Vec::new()));
        if finish.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("a completion entered the module beside another upcall");
        }
        if module_usb::poll(OWNER, token, id, &mut []).0 != 0 {
            return TestResult::Fail("the running upcall cannot see the result");
        }
        drop(upcall);
        if finish.as_mut().poll(&mut cx) != Poll::Ready(()) {
            return TestResult::Fail("the completion did not get its turn");
        }
        TestResult::Pass
    })();
    super::__retire_for_test(token);
    result
}
kernel_test_in!(
    "drivers/usb/module-datapath",
    smoke_module_datapath_completion_takes_its_turn
);
