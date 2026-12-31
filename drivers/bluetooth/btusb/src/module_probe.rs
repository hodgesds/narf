// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `btusb.ko`: a USB Bluetooth HCI transport written only against KSYMTAB
//! exports (`modules/src/kabi.rs`).
//!
//! The probe registers nothing with the host stack itself. It reads the
//! configuration descriptor, finds the HCI interface's endpoints and hands
//! the rest to the device's 1 ms poller (and to every USB completion, which
//! runs the same service step):
//!
//! 1. GET_DESCRIPTOR(DEVICE) for the vendor and product id. Controllers
//!    that need a vendor firmware download before they answer HCI
//!    correctly (Intel, Realtek, MediaTek, Qualcomm, Broadcom patch RAM —
//!    the `btusb_quirks` families and vendors Linux routes through
//!    `btintel` / `btrtl` / `btmtk` / `btqca` / `btbcm`) are declined: the
//!    module leaves them unregistered and says so, because registering a
//!    controller still in its boot loader would publish an `hciN` that
//!    cannot work. The built-in driver runs those sequences.
//! 2. `narf_usb_configure` for the interrupt-IN and bulk pair, then
//!    SET_CONFIGURATION.
//! 3. Arm one interrupt-IN request (one `wMaxPacketSize` each, like Linux
//!    `btusb_submit_intr_urb`) and one 4 KiB bulk-IN request, and publish
//!    the transport with `narf_hci_register`. The host runs its controller
//!    bring-up over the `send` / `receive` callbacks.
//!
//! Commands go out on EP0 as class requests to the HCI interface, ACL data
//! through a bounded queue on the bulk-OUT endpoint (the USB KABI carries
//! one request per endpoint at a time), and received transfers are framed
//! into HCI packets by `hci_usb::Reassembler`. SCO is refused with
//! `-EOPNOTSUPP`: the USB KABI has no isochronous transfers, and the host
//! reports that to SCO sockets instead of dropping audio.
//!
//! System sleep parks the host's pump through `narf_hci_control` from the
//! device PM callback and resumes it on wake. Detach retires the USB
//! context, which retires the HCI transport with it and stops the poller.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_module_rt::printkln;
use narf_module_rt::sync::SpinLock;

use crate::hci_usb::{self, HciEndpoints, Reassembler, Stream};

#[path = "../../../../bluetooth/src/btusb_quirks.rs"]
#[allow(dead_code)]
mod btusb_quirks;

const NAME: &[u8] = b"btusb-module";

/// `usb_device_id` match flags (`narf_bus::module_usb`): interface class,
/// subclass and protocol — Linux `btusb_table`'s `USB_DEVICE_INFO(0xe0,
/// 0x01, 0x01)` row.
const MATCH_INTERFACE: u16 = (1 << 1) | (1 << 2) | (1 << 3);
/// The flag of `narf_register_usb_driver` for a driver whose device alone may
/// move its link into U1 or U2 (`disable_hub_initiated_lpm`).
const DRIVER_DISABLE_HUB_INITIATED_LPM: u16 = 1 << 6;

/// Standard requests.
const STD_REQ_GET_DESCRIPTOR: u8 = 0x06;
const STD_REQ_SET_CONFIGURATION: u8 = 0x09;
const DEVICE_DESCRIPTOR_LEN: usize = 18;

/// Bulk-IN request size: a multiple of every bulk `wMaxPacketSize`, so a
/// request only ends early on a short packet.
const ACL_RX_LEN: usize = 4096;
/// Received packets queued for the host before the oldest is dropped. The
/// host drains these from its pump; the bound keeps a stalled host from
/// growing the module heap without limit.
const RX_QUEUE: usize = 64;
/// ACL packets waiting for the bulk-OUT endpoint before `send` pushes back
/// with `-EAGAIN` (which the host retries).
const TX_QUEUE: usize = 32;
/// HCI Command control transfers in flight. The host's command credit is
/// usually one; this only bounds what an errant host can queue.
const MAX_COMMANDS: usize = 8;
/// Consecutive failed IN transfers before the device is given up on.
const MAX_IN_ERRORS: u32 = 8;

const EAGAIN: i32 = -11;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const EOPNOTSUPP: i32 = -95;
const ENOBUFS: i32 = -105;
const EHOSTDOWN: i32 = -112;
const ECANCELED: i32 = -125;

/// `narf_hci_control` operations.
const HCI_STATUS: u32 = 0;
const HCI_PARK: u32 = 1;
const HCI_RESUME: u32 = 2;
const HCI_UNREGISTER: u32 = 3;

/// `narf_register_device_pm` events.
const PM_SUSPEND: u32 = 1;
const PM_RESUME: u32 = 2;
const PM_SHUTDOWN: u32 = 3;

unsafe extern "C" {
    #[allow(clippy::too_many_arguments)]
    fn narf_register_usb_driver(
        name: *const u8,
        name_len: usize,
        match_flags: u16,
        vendor: u16,
        product: u16,
        class: u8,
        subclass: u8,
        protocol: u8,
        probe: usize,
    ) -> i32;
    fn narf_usb_config_descriptor(dev: u64, buf: *mut u8, len: usize, out_len: *mut usize) -> i32;
    fn narf_usb_configure(
        dev: u64,
        endpoints: *const u8,
        count: usize,
        callback: usize,
        cookie: u64,
        out_urb: *mut u64,
    ) -> i32;
    fn narf_usb_control(
        dev: u64,
        setup: *const u8,
        data: *const u8,
        len: usize,
        callback: usize,
        cookie: u64,
        out_urb: *mut u64,
    ) -> i32;
    fn narf_usb_submit(
        dev: u64,
        endpoint: u8,
        data: *const u8,
        len: usize,
        callback: usize,
        cookie: u64,
        out_urb: *mut u64,
    ) -> i32;
    fn narf_usb_poll(dev: u64, urb: u64, buf: *mut u8, len: usize, out_len: *mut usize) -> i32;
    fn narf_usb_cancel(dev: u64, urb: u64) -> i32;
    fn narf_usb_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_register_device_pm(dev: u64, callback: usize, cookie: u64) -> i32;
    fn narf_hci_register(dev: u64, send: usize, receive: usize) -> i32;
    fn narf_hci_control(dev: u64, op: u32) -> i32;
}

// ── USB requests ────────────────────────────────────────────────────────

/// Submit one EP0 request; `data` is the OUT data stage (empty for IN).
fn submit_control(token: u64, setup: [u8; 8], data: &[u8]) -> Result<u64, i32> {
    let mut urb = 0u64;
    let ptr = if data.is_empty() {
        core::ptr::null()
    } else {
        data.as_ptr()
    };
    // SAFETY: `setup` names 8 bytes and `ptr` `data.len()` readable bytes
    // (null when empty), both copied before return; `kick` is this
    // module's callback; `urb` is a live local.
    let rc = unsafe {
        narf_usb_control(
            token,
            setup.as_ptr(),
            ptr,
            data.len(),
            kick as *const () as usize,
            token,
            &mut urb,
        )
    };
    if rc == 0 {
        Ok(urb)
    } else {
        Err(rc)
    }
}

/// Submit one bulk/interrupt request: IN with capacity `len`, or OUT with
/// `data`.
fn submit(token: u64, endpoint: u8, data: Option<&[u8]>, len: usize) -> Result<u64, i32> {
    let mut urb = 0u64;
    let (ptr, len) = match data {
        Some(bytes) => (bytes.as_ptr(), bytes.len()),
        None => (core::ptr::null(), len),
    };
    // SAFETY: for OUT `ptr` names `len` readable bytes, copied before
    // return; for IN it is null as the export requires. `kick` is this
    // module's callback; `urb` is a live local.
    let rc = unsafe {
        narf_usb_submit(
            token,
            endpoint,
            ptr,
            len,
            kick as *const () as usize,
            token,
            &mut urb,
        )
    };
    if rc == 0 {
        Ok(urb)
    } else {
        Err(rc)
    }
}

/// Poll one request: `None` while pending, else the terminal status and
/// (for IN) the bytes copied into `buf`.
fn collect(token: u64, urb: u64, buf: &mut [u8]) -> Option<Result<usize, i32>> {
    let mut got = 0usize;
    let (ptr, len) = if buf.is_empty() {
        (core::ptr::null_mut(), 0)
    } else {
        (buf.as_mut_ptr(), buf.len())
    };
    // SAFETY: `ptr` names `len` writable bytes (null when 0) and `got` is
    // a live local; `urb` is this module's own request on `token`.
    match unsafe { narf_usb_poll(token, urb, ptr, len, &mut got) } {
        EAGAIN => None,
        0 => Some(Ok(got)),
        error => Some(Err(error)),
    }
}

// ── Device state ────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// GET_DESCRIPTOR(DEVICE) in flight.
    Identify,
    /// Endpoint configuration in flight.
    Configure,
    /// SET_CONFIGURATION in flight.
    SetConfig,
    /// Pipes armed; `narf_hci_register` next.
    Register,
    /// Registered; the host is bringing the controller up.
    Attaching,
    /// The host owns a ready controller.
    Online,
    /// Parked for system sleep.
    Suspended,
    /// Needs vendor firmware setup this module does not run.
    Declined,
    /// Gave up (transfer errors, refused registration, detach).
    Failed,
}

#[derive(Debug)]
struct State {
    phase: Phase,
    endpoints: HciEndpoints,
    /// GET_DESCRIPTOR / configure / SET_CONFIGURATION request.
    setup_urb: u64,
    event_urb: u64,
    acl_in_urb: u64,
    acl_out_urb: u64,
    commands: Vec<u64>,
    tx: VecDeque<Vec<u8>>,
    events: VecDeque<Vec<u8>>,
    acl: VecDeque<Vec<u8>>,
    event_rx: Reassembler,
    acl_rx: Reassembler,
    in_errors: u32,
    dropped: u64,
    /// `narf_hci_register` succeeded and the transport has not been
    /// withdrawn yet.
    registered: bool,
}

#[derive(Debug)]
struct Device {
    token: u64,
    state: SpinLock<State>,
}

static DEVICES: SpinLock<Vec<Arc<Device>>> = SpinLock::new(Vec::new());

fn device(token: u64) -> Option<Arc<Device>> {
    DEVICES.lock().iter().find(|d| d.token == token).cloned()
}

/// Whether a controller needs a vendor setup sequence before generic HCI
/// works: a `btusb_quirks` family with a firmware download (the built-in
/// driver's `setup_*` dispatch, which also covers Linux's vendor-wide
/// Realtek 0x0bda and MediaTek 0x0e8d rows), or any other Intel 0x8087
/// part, which Linux leaves to its Intel driver rather than generic HCI.
fn needs_vendor_setup(vendor: u16, product: u16) -> bool {
    use btusb_quirks::Quirk;
    if vendor == 0x8087 {
        return true;
    }
    btusb_quirks::identify(vendor, product)
        .is_some_and(|quirk| !matches!(quirk, Quirk::Csr | Quirk::Marvell))
}

fn queue_rx(queue: &mut VecDeque<Vec<u8>>, dropped: &mut u64, packet: &[u8]) {
    if queue.len() >= RX_QUEUE {
        queue.pop_front();
        *dropped += 1;
    }
    queue.push_back(packet.to_vec());
}

impl Device {
    /// Advance bring-up and move data. Runs from the 1 ms poller and every
    /// completion; a contended lock means another CPU is already here.
    fn service(&self) {
        let Some(mut state) = self.state.try_lock() else {
            return;
        };
        match state.phase {
            Phase::Identify => self.identify(&mut state),
            Phase::Configure => self.configure_done(&mut state),
            Phase::SetConfig => self.set_config_done(&mut state),
            Phase::Register => {
                state.phase = Phase::Attaching;
                drop(state);
                self.register();
            }
            Phase::Attaching => {
                // SAFETY: this module's own registered token.
                match unsafe { narf_hci_control(self.token, HCI_STATUS) } {
                    0 => state.phase = Phase::Online,
                    EAGAIN => {}
                    error => {
                        printkln!("btusb.ko: host bring-up failed ({error})");
                        self.fail(&mut state);
                        return;
                    }
                }
                self.pump(&mut state);
            }
            Phase::Online => self.pump(&mut state),
            Phase::Suspended | Phase::Declined | Phase::Failed => {}
        }
    }

    fn identify(&self, state: &mut State) {
        let mut descriptor = [0u8; DEVICE_DESCRIPTOR_LEN];
        match collect(self.token, state.setup_urb, &mut descriptor) {
            None => {}
            Some(Ok(n)) if n == DEVICE_DESCRIPTOR_LEN && descriptor[1] == 0x01 => {
                let vendor = u16::from_le_bytes([descriptor[8], descriptor[9]]);
                let product = u16::from_le_bytes([descriptor[10], descriptor[11]]);
                if needs_vendor_setup(vendor, product) {
                    printkln!(
                        "btusb.ko: {vendor:04x}:{product:04x} needs vendor firmware setup, \
                         which the built-in btusb runs; not registering it"
                    );
                    state.phase = Phase::Declined;
                    return;
                }
                printkln!("btusb.ko: {vendor:04x}:{product:04x} generic HCI controller");
                let ep = state.endpoints;
                let endpoints = [ep.event_in, ep.acl_in, ep.acl_out];
                let mut urb = 0u64;
                // SAFETY: `endpoints` names three readable bytes; `kick`
                // is this module's callback; `urb` is a live local.
                let rc = unsafe {
                    narf_usb_configure(
                        self.token,
                        endpoints.as_ptr(),
                        endpoints.len(),
                        kick as *const () as usize,
                        self.token,
                        &mut urb,
                    )
                };
                if rc != 0 {
                    printkln!("btusb.ko: endpoint configuration refused ({rc})");
                    self.fail(state);
                    return;
                }
                state.setup_urb = urb;
                state.phase = Phase::Configure;
            }
            Some(result) => {
                printkln!("btusb.ko: device descriptor read failed ({result:?})");
                self.fail(state);
            }
        }
    }

    fn configure_done(&self, state: &mut State) {
        match collect(self.token, state.setup_urb, &mut []) {
            None => {}
            Some(Ok(_)) => {
                let setup = [
                    0x00,
                    STD_REQ_SET_CONFIGURATION,
                    state.endpoints.config_value,
                    0,
                    0,
                    0,
                    0,
                    0,
                ];
                match submit_control(self.token, setup, &[]) {
                    Ok(urb) => {
                        state.setup_urb = urb;
                        state.phase = Phase::SetConfig;
                    }
                    Err(error) => {
                        printkln!("btusb.ko: SET_CONFIGURATION refused ({error})");
                        self.fail(state);
                    }
                }
            }
            Some(Err(error)) => {
                printkln!("btusb.ko: endpoint configuration failed ({error})");
                self.fail(state);
            }
        }
    }

    fn set_config_done(&self, state: &mut State) {
        match collect(self.token, state.setup_urb, &mut []) {
            None => {}
            Some(Ok(_)) => {
                state.setup_urb = 0;
                if self.arm_event(state).and(self.arm_acl_in(state)).is_err() {
                    self.fail(state);
                    return;
                }
                state.phase = Phase::Register;
            }
            Some(Err(error)) => {
                printkln!("btusb.ko: SET_CONFIGURATION failed ({error})");
                self.fail(state);
            }
        }
    }

    fn register(&self) {
        // SAFETY: `send` / `receive` are this module's C callbacks with the
        // documented signatures; the token is this probe's USB context. The
        // host pins the module for every invocation.
        let rc = unsafe {
            narf_hci_register(
                self.token,
                send as *const () as usize,
                receive as *const () as usize,
            )
        };
        let mut state = self.state.lock();
        if rc == 0 {
            state.registered = true;
        } else {
            printkln!("btusb.ko: HCI registration refused ({rc})");
            self.fail(&mut state);
        }
    }

    fn arm_event(&self, state: &mut State) -> Result<(), i32> {
        let len = usize::from(state.endpoints.event_max_packet).min(hci_usb::MAX_EVENT);
        state.event_urb = submit(self.token, state.endpoints.event_in, None, len)?;
        Ok(())
    }

    fn arm_acl_in(&self, state: &mut State) -> Result<(), i32> {
        state.acl_in_urb = submit(self.token, state.endpoints.acl_in, None, ACL_RX_LEN)?;
        Ok(())
    }

    /// Collect finished requests, frame what arrived, re-arm the IN pipes
    /// and start the next queued ACL transmission.
    fn pump(&self, state: &mut State) {
        let mut buf = [0u8; ACL_RX_LEN];

        if state.event_urb != 0 {
            let len = usize::from(state.endpoints.event_max_packet).min(hci_usb::MAX_EVENT);
            if let Some(result) = collect(self.token, state.event_urb, &mut buf[..len]) {
                state.event_urb = 0;
                if !self.received(state, Stream::Event, result, &buf)
                    || self.arm_event(state).is_err()
                {
                    self.fail(state);
                    return;
                }
            }
        }

        if state.acl_in_urb != 0 {
            if let Some(result) = collect(self.token, state.acl_in_urb, &mut buf) {
                state.acl_in_urb = 0;
                if !self.received(state, Stream::Acl, result, &buf)
                    || self.arm_acl_in(state).is_err()
                {
                    self.fail(state);
                    return;
                }
            }
        }

        state
            .commands
            .retain(|&urb| match collect(self.token, urb, &mut []) {
                None => true,
                Some(Ok(_)) => false,
                Some(Err(error)) => {
                    printkln!("btusb.ko: HCI command transfer failed ({error})");
                    false
                }
            });

        self.start_tx(state);
    }

    /// Account one terminal IN request. `false` once the pipe is dead.
    fn received(
        &self,
        state: &mut State,
        stream: Stream,
        result: Result<usize, i32>,
        buf: &[u8],
    ) -> bool {
        let n = match result {
            Ok(n) => n,
            Err(ENODEV) | Err(ECANCELED) => return false,
            Err(error) => {
                state.in_errors += 1;
                if state.in_errors >= MAX_IN_ERRORS {
                    printkln!("btusb.ko: {stream:?} pipe failing ({error}), giving up");
                    return false;
                }
                match stream {
                    Stream::Event => state.event_rx.reset(),
                    Stream::Acl => state.acl_rx.reset(),
                }
                return true;
            }
        };
        state.in_errors = 0;
        let State {
            event_rx,
            acl_rx,
            events,
            acl,
            dropped,
            ..
        } = state;
        let (rx, queue) = match stream {
            Stream::Event => (event_rx, events),
            Stream::Acl => (acl_rx, acl),
        };
        if !rx.push(&buf[..n], &mut |packet| queue_rx(queue, dropped, packet)) {
            printkln!("btusb.ko: {stream:?} framing lost, resynchronising");
        }
        true
    }

    /// Stop for good: refuse further traffic and cancel IN requests. The
    /// HCI transport is withdrawn by [`Device::retire`], outside the
    /// host's `send` / `receive` callbacks, which this may run inside.
    fn fail(&self, state: &mut State) {
        state.phase = Phase::Failed;
        for urb in [state.event_urb, state.acl_in_urb] {
            if urb != 0 {
                // SAFETY: this module's own pending request on `token`.
                let _ = unsafe { narf_usb_cancel(self.token, urb) };
            }
        }
        state.event_urb = 0;
        state.acl_in_urb = 0;
        state.tx.clear();
        state.events.clear();
        state.acl.clear();
    }

    /// Forget a declined or failed device: withdraw its HCI transport (the
    /// host unregisters `hciN`) and drop it from the device table.
    fn retire(&self) {
        let registered = core::mem::take(&mut self.state.lock().registered);
        if registered {
            // SAFETY: this module's own registered token. Never called
            // from inside the host's transport callbacks.
            let _ = unsafe { narf_hci_control(self.token, HCI_UNREGISTER) };
        }
        DEVICES.lock().retain(|d| d.token != self.token);
    }

    /// Start the next queued ACL transmission once the bulk-OUT endpoint
    /// is free.
    fn start_tx(&self, state: &mut State) {
        if state.acl_out_urb != 0 {
            match collect(self.token, state.acl_out_urb, &mut []) {
                None => return,
                Some(Ok(_)) => {}
                Some(Err(error)) => printkln!("btusb.ko: ACL transmit failed ({error})"),
            }
            state.acl_out_urb = 0;
        }
        if let Some(packet) = state.tx.pop_front() {
            match submit(
                self.token,
                state.endpoints.acl_out,
                Some(&packet),
                packet.len(),
            ) {
                Ok(urb) => state.acl_out_urb = urb,
                Err(error) => printkln!("btusb.ko: ACL transmit refused ({error})"),
            }
        }
    }

    fn pm(&self, event: u32) -> i32 {
        let Some(mut state) = self.state.try_lock() else {
            return 1; // In progress: the kernel calls again.
        };
        match (event, state.phase) {
            (PM_SUSPEND, Phase::Online) => {
                // SAFETY: this module's own registered token.
                let rc = unsafe { narf_hci_control(self.token, HCI_PARK) };
                if rc != 0 {
                    return rc;
                }
                state.phase = Phase::Suspended;
                0
            }
            (PM_RESUME, Phase::Suspended) => {
                // The IN requests stayed queued across the sleep; the next
                // pump collects whatever they finished with (an error
                // re-arms the pipe) and resumes framing.
                state.phase = Phase::Online;
                drop(state);
                // SAFETY: resume the transport parked at suspend.
                unsafe { narf_hci_control(self.token, HCI_RESUME) }
            }
            (PM_SHUTDOWN, _) => {
                self.fail(&mut state);
                drop(state);
                self.retire();
                0
            }
            _ => 0,
        }
    }
}

// ── Callbacks ───────────────────────────────────────────────────────────

/// Completion callback and 1 ms poller: service the device. Once the
/// device is declined or failed the poller retires it and stops.
extern "C" fn kick(token: u64) -> i32 {
    let Some(device) = device(token) else {
        return ENODEV;
    };
    device.service();
    let terminal = device
        .state
        .try_lock()
        .is_some_and(|s| matches!(s.phase, Phase::Declined | Phase::Failed));
    if terminal {
        device.retire();
        return 1;
    }
    0
}

extern "C" fn send(token: u64, packet: u32, bytes: *const u8, len: usize) -> i32 {
    if bytes.is_null() || len == 0 {
        return EINVAL;
    }
    let Some(device) = device(token) else {
        return ENODEV;
    };
    // SAFETY: the host lends `len` readable bytes for this call.
    let bytes = unsafe { core::slice::from_raw_parts(bytes, len) };
    let Some(mut state) = device.state.try_lock() else {
        return EAGAIN;
    };
    match state.phase {
        Phase::Attaching | Phase::Online => {}
        Phase::Suspended => return EHOSTDOWN,
        _ => return ENODEV,
    }
    match packet {
        hci_usb::PKT_COMMAND => {
            if !hci_usb::command_is_well_formed(bytes) {
                return EINVAL;
            }
            if state.commands.len() >= MAX_COMMANDS {
                return EAGAIN;
            }
            let setup = hci_usb::command_setup(state.endpoints.interface, bytes.len());
            match submit_control(token, setup, bytes) {
                Ok(urb) => {
                    state.commands.push(urb);
                    0
                }
                Err(error) => error,
            }
        }
        hci_usb::PKT_ACL => {
            if !(hci_usb::ACL_HEADER..=hci_usb::MAX_ACL).contains(&len) {
                return EINVAL;
            }
            if state.tx.len() >= TX_QUEUE {
                return EAGAIN;
            }
            state.tx.push_back(bytes.to_vec());
            device.start_tx(&mut state);
            0
        }
        // No isochronous transfers over the USB KABI.
        hci_usb::PKT_SCO => EOPNOTSUPP,
        _ => EINVAL,
    }
}

extern "C" fn receive(token: u64, packet: u32, out: *mut u8, len: usize) -> i32 {
    if out.is_null() || len == 0 {
        return EINVAL;
    }
    let Some(device) = device(token) else {
        return ENODEV;
    };
    let Some(mut state) = device.state.try_lock() else {
        return 0;
    };
    match state.phase {
        Phase::Attaching | Phase::Online => {}
        Phase::Suspended => return EHOSTDOWN,
        _ => return ENODEV,
    }
    // Collect what has landed since the last poller pass.
    device.pump(&mut state);
    if state.phase == Phase::Failed {
        return ENODEV;
    }
    let queue = match packet {
        hci_usb::PKT_EVENT => &mut state.events,
        hci_usb::PKT_ACL => &mut state.acl,
        hci_usb::PKT_SCO => return 0,
        _ => return EINVAL,
    };
    let Some(front) = queue.front() else {
        return 0;
    };
    if front.len() > len {
        // The host lends buffers sized for the largest packet of each
        // stream, so this is a contract violation: drop the packet.
        queue.pop_front();
        return ENOSPC;
    }
    let bytes = queue.pop_front().unwrap_or_default();
    // SAFETY: `bytes.len() <= len`, and the host lends `len` writable bytes.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    bytes.len() as i32
}

extern "C" fn power(token: u64, event: u32, _target: u32) -> i32 {
    device(token).map_or(0, |device| device.pm(event))
}

// ── Probe ───────────────────────────────────────────────────────────────

fn probe(token: u64) -> Result<(), i32> {
    let mut config = [0u8; 512];
    let mut len = 0usize;
    // SAFETY: `config` names its length in writable bytes; `len` is a live
    // local.
    let rc =
        unsafe { narf_usb_config_descriptor(token, config.as_mut_ptr(), config.len(), &mut len) };
    if rc == ENOBUFS {
        printkln!(
            "btusb.ko: configuration descriptor larger than {} bytes",
            config.len()
        );
        return Err(ENODEV);
    }
    if rc != 0 {
        return Err(rc);
    }
    let endpoints = hci_usb::parse_hci_endpoints(&config[..len.min(config.len())]).ok_or(ENODEV)?;
    let device_descriptor = [
        0x80,
        STD_REQ_GET_DESCRIPTOR,
        0x00,
        0x01,
        0x00,
        0x00,
        DEVICE_DESCRIPTOR_LEN as u8,
        0x00,
    ];
    let device = Arc::new(Device {
        token,
        state: SpinLock::new(State {
            phase: Phase::Identify,
            endpoints,
            setup_urb: 0,
            event_urb: 0,
            acl_in_urb: 0,
            acl_out_urb: 0,
            commands: Vec::new(),
            tx: VecDeque::new(),
            events: VecDeque::new(),
            acl: VecDeque::new(),
            event_rx: Reassembler::new(Stream::Event),
            acl_rx: Reassembler::new(Stream::Acl),
            in_errors: 0,
            dropped: 0,
            registered: false,
        }),
    });
    {
        let mut devices = DEVICES.lock();
        // A re-probe of the same token (reattach) replaces the stale entry.
        devices.retain(|d| d.token != token);
        devices.push(device.clone());
    }
    // The completion can run `kick` on another CPU before the submit returns.
    // It must not see a request id that is not stored yet: `kick` leaves a
    // locked state to the next pass of the poller.
    let submitted = {
        let mut state = device.state.lock();
        submit_control(token, device_descriptor, &[]).map(|urb| state.setup_urb = urb)
    };
    let started = submitted.and_then(|()| {
        // SAFETY: `kick` is this module's poller callback; the token is
        // this probe's USB context.
        match unsafe { narf_usb_spawn_poller(token, kick as *const () as usize, token) } {
            0 => Ok(()),
            error => Err(error),
        }
    });
    if let Err(error) = started {
        DEVICES.lock().retain(|d| d.token != token);
        return Err(error);
    }
    // System sleep: park the host pump. Not fatal if the kernel refuses;
    // the controller then simply sees the bus suspend under it.
    // SAFETY: `power` is this module's PM callback with the documented
    // signature; the registration lives as long as the USB context.
    let pm = unsafe { narf_register_device_pm(token, power as *const () as usize, token) };
    if pm != 0 {
        printkln!("btusb.ko: system sleep registration refused ({pm})");
    }
    Ok(())
}

extern "C" fn probe_c(token: u64, _reserved: u64) -> i32 {
    probe(token).map_or_else(|error| error, |()| 0)
}

pub(crate) fn register() -> i32 {
    // SAFETY: `NAME` is 'static; `probe_c` has the USB probe ABI. The
    // loader withdraws the match before unmapping this image.
    unsafe {
        narf_register_usb_driver(
            NAME.as_ptr(),
            NAME.len(),
            MATCH_INTERFACE | DRIVER_DISABLE_HUB_INITIATED_LPM,
            0,
            0,
            hci_usb::CLASS_WIRELESS,
            hci_usb::SUBCLASS_RF,
            hci_usb::PROTOCOL_BLUETOOTH,
            probe_c as *const () as usize,
        )
    }
}

pub(crate) fn exit() {
    let devices = DEVICES.lock().clone();
    for device in devices {
        device.fail(&mut device.state.lock());
        device.retire();
    }
}
