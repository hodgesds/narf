// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB transfer datapath for loadable modules.
//!
//! The registration half (`narf_register_usb_driver`, in
//! [`crate::class_registry`]) offers a module a device no built-in driver
//! claimed. This file is what lets that module *drive* the device. It is the
//! USB-stack implementation of [`narf_bus::module_usb::Datapath`], reached
//! from the `narf_usb_*` kernel-ABI exports.
//!
//! ## Model
//!
//! * **Context.** [`open`] mints one context per `(module, device token)`
//!   immediately before the module's probe runs, holding the
//!   `Arc<USBDevice>` and the configuration descriptor the device was
//!   matched with. The module only ever holds the opaque token; every hook
//!   finds the context by `(owner, token)`, so one module can never reach a
//!   device it was not probed for. A declined probe, a detach, or module
//!   unload retires the context.
//! * **Requests ("URBs").** Control, endpoint-configuration, bulk and
//!   interrupt requests are kernel-owned. Each gets a never-reused id. All
//!   data moves by copy: OUT payloads are copied in at submit, IN payloads
//!   are copied out at poll. Transfer buffers are xHCI endpoint pages, so
//!   module memory is never a DMA target and unload never races hardware
//!   writes into module data.
//! * **Completion.** Futures (control, configure, bulk stop) run in in-tree
//!   tasks; bulk and interrupt completions are found by a per-context pump
//!   task polling the xHCI event queue every millisecond while anything is
//!   pending. A terminal request optionally fires the module's completion
//!   callback, always outside every lock here and always through the
//!   module callback gate (`narf_bus::module_usb::call_module_usb_callback`),
//!   which refuses once the module is no longer Live.
//! * **Serial node.** A module USB-serial driver can publish a
//!   `/dev/ttyUSB<N>` node backed by its device: writers' bytes queue in the
//!   node's TX ring and kick the module; the module moves them with
//!   `serial_tx` and delivers received bytes with `serial_rx`. Family
//!   code 4 publishes a `/dev/ttyACM<N>` node instead (cdc_acm.ko):
//!   same byte datapath, termios/modem actuation through the ttyACM
//!   bridge transport seam below.
//!
//! Lock order: `CONTEXTS` → xHCI-internal locks. No lock is held across an
//! `.await` or a module callback, except the module's turn
//! ([`module_upcall_turn`]) around the callback of a completion task.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_bus::driver_match::module_upcall_turn;
use narf_bus::module_usb::{self, Completion, Datapath, VideoFrameInfo};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

use crate::class_registry as registry;
use crate::device::{BulkToken, USBDevice, UsbError};
use crate::serial::devfs_bridge;
use crate::serial::ChipFamily;
use crate::usb_power::DriverPm;
use crate::usbdev::Owner;
use crate::xhci::{EndpointConfig, EndpointKind};

/// Most simultaneously live module USB contexts (all modules together).
const MAX_CONTEXTS: usize = 32;
/// Most unconsumed requests one context may hold.
pub const MAX_URBS: usize = 32;

const EINVAL: i32 = -22;
const ENODEV: i32 = -19;
const EBUSY: i32 = -16;
const EAGAIN: i32 = -11;
const ENOSPC: i32 = -28;
const ENOBUFS: i32 = -105;
const EOPNOTSUPP: i32 = -95;
const ECANCELED: i32 = -125;
const EPIPE: i32 = -32;
const EPROTO: i32 = -71;
const EOVERFLOW: i32 = -75;
const ETIMEDOUT: i32 = -110;
const EIO: i32 = -5;
const EHOSTUNREACH: i32 = -113;
const ENOMEM: i32 = -12;

/// Standard `SET_ADDRESS`: the xHCI controller owns device addressing, so a
/// module may not issue it on EP0.
const STD_REQ_SET_ADDRESS: u8 = 0x05;

/// Linux-style URB status for a USB-layer failure.
fn errno(error: UsbError) -> i32 {
    match error {
        UsbError::Stall => EPIPE,
        UsbError::TransactionError => EPROTO,
        UsbError::Babble | UsbError::BufferTooSmall => EOVERFLOW,
        UsbError::Timeout => ETIMEDOUT,
        UsbError::StaleSlot => ENODEV,
        UsbError::NotConfigured => EINVAL,
        // `XhciError::NotReady`: the endpoint already owns a TD.
        UsbError::HardwareError(0xFE) => EBUSY,
        // `XhciError::NoMemory`
        UsbError::HardwareError(0xFB) => ENOMEM,
        UsbError::HardwareError(_) => EIO,
    }
}

enum Pending {
    /// A control or configure future runs in its own task.
    Future,
    /// [`autopm_get`] waits until the device is awake. It is no use of the
    /// device, which may be reset meanwhile.
    Waking,
    /// A posted bulk or isochronous TD; the pump polls its receipt.
    Bulk {
        receipt: BulkToken,
        is_in: bool,
        len: usize,
        /// An isochronous-IN TD (`begin_isoch_in`), stopped and polled
        /// through the isoch paths rather than the bulk ones.
        isoch: bool,
    },
    /// An armed interrupt-IN endpoint; the pump polls it.
    InterruptIn { dci: u8, len: usize },
    /// A staged interrupt-OUT TRB; the pump polls its completion.
    InterruptOut { dci: u8, len: usize },
    /// A bulk TD whose stop is in flight in a kernel task.
    Stopping,
}

enum State {
    Pending(Pending),
    Done {
        status: i32,
        actual: usize,
        data: Vec<u8>,
    },
}

struct Urb {
    id: u64,
    /// Endpoint address a bulk/interrupt/isochronous request runs on;
    /// 0 for control, configure and set-interface requests.
    endpoint: u8,
    state: State,
    done: Completion,
}

struct Context {
    owner: u64,
    token: u64,
    device: Arc<USBDevice>,
    config: Vec<u8>,
    /// Endpoints a completed `configure` request enabled.
    configured: Vec<EndpointConfig>,
    /// Interrupt-IN endpoints already armed, with the armed length: the
    /// xHCI poll re-arms after every report, so later requests only wait.
    armed: Vec<(u8, usize)>,
    urbs: Vec<Urb>,
    /// What IN requests are received in ([`room`]).
    scratch: Vec<u8>,
    pump_running: bool,
    serial: Option<u32>,
    /// The serial node is a ttyACM (family 4), not a ttyUSB.
    serial_acm: bool,
    /// Alternate settings a completed `set_interface` selected, with the
    /// endpoints it configured: `(interface, alt, endpoint addresses)`.
    alt_settings: Vec<(u8, u8, Vec<u8>)>,
    /// The module-backed `/dev/video<N>` nodes, each with the number of its
    /// VideoStreaming interface.
    video: Vec<(u8, u32)>,
    /// The device was reset, and the module does not know it yet.
    reset: bool,
    /// `usage_count`: the references that keep the device awake.
    usage: u32,
    /// `intf->needs_remote_wakeup`.
    needs_remote_wakeup: bool,
}

struct ModulePort {
    index: u32,
    /// ttyACM index namespace (family 4) vs ttyUSB.
    acm: bool,
    owner: u64,
    token: u64,
    kick: Completion,
}

static CONTEXTS: IrqSafeSpinLock<Vec<Context>> = IrqSafeSpinLock::new(Vec::new());
static PORTS: IrqSafeSpinLock<TcbVec<ModulePort>> = IrqSafeSpinLock::new(TcbVec::new());
static NEXT_URB: AtomicU64 = AtomicU64::new(1);

fn next_urb_id() -> Result<u64, i32> {
    NEXT_URB
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(1))
        .map_err(|_| EOVERFLOW)
}

fn find(contexts: &mut [Context], owner: u64, token: u64) -> Result<&mut Context, i32> {
    contexts
        .iter_mut()
        .find(|c| c.owner == owner && c.token == token)
        .ok_or(ENODEV)
}

fn fire(owner: u64, done: Completion) {
    if let Some(callback) = done.callback {
        let _ = module_usb::call_module_usb_callback(owner, callback, done.cookie);
    }
}

/// [`fire`] from a completion task. It takes the module's turn, as its
/// pollers and interrupt tasks do ([`module_upcall_turn`]), so a completion
/// never meets one of them or another completion on a second CPU. The
/// callbacks that run inside a call of the module or a system call
/// ([`cancel`], [`serial_kick`], the video requests) do not take it: their
/// caller may hold it.
async fn fire_in_turn(owner: u64, token: u64, done: Completion) {
    if done.callback.is_none() {
        return;
    }
    let turn = module_upcall_turn(owner);
    let _upcall = turn.lock().await;
    // The device may have gone while this waited for its turn.
    if context_live(owner, token) {
        fire(owner, done);
    }
}

// ── Context lifetime ────────────────────────────────────────────────

/// Mint the context a module's probe will drive. Called by the class
/// registry immediately before it invokes the module's probe; an existing
/// context for the same token (a stale one from a previous attach of the
/// slot) is retired first. `false` when the device cannot be offered.
pub(crate) fn open(owner: u64, token: u64, device: Arc<USBDevice>, config: &[u8]) -> bool {
    if config.len() > module_usb::MAX_CONFIG_DESCRIPTOR {
        return false;
    }
    retire_token(token);
    let mut contexts = CONTEXTS.lock();
    if contexts.len() >= MAX_CONTEXTS {
        return false;
    }
    contexts.push(Context {
        owner,
        token,
        device,
        config: config.to_vec(),
        configured: Vec::new(),
        armed: Vec::new(),
        urbs: Vec::new(),
        scratch: Vec::new(),
        pump_running: false,
        serial: None,
        serial_acm: false,
        alt_settings: Vec::new(),
        video: Vec::new(),
        reset: false,
        usage: 0,
        needs_remote_wakeup: false,
    });
    true
}

/// Retire the context for one device token (declined probe, detach).
pub(crate) fn retire_token(token: u64) {
    let removed: Vec<Context> = {
        let mut contexts = CONTEXTS.lock();
        let (gone, kept): (Vec<Context>, Vec<Context>) = core::mem::take(&mut *contexts)
            .into_iter()
            .partition(|c| c.token == token);
        *contexts = kept;
        gone
    };
    removed.into_iter().for_each(teardown);
}

/// Retire every context one module owns. The loader calls this (through
/// the registration host's `unregister`) after the module's exit hook and
/// before its text is unmapped.
pub(crate) fn retire_owner(owner: u64) {
    let removed: Vec<Context> = {
        let mut contexts = CONTEXTS.lock();
        let (gone, kept): (Vec<Context>, Vec<Context>) = core::mem::take(&mut *contexts)
            .into_iter()
            .partition(|c| c.owner == owner);
        *contexts = kept;
        gone
    };
    removed.into_iter().for_each(teardown);
}

/// Release a retired context's resources. No module callback runs from
/// here: pending requests are simply dropped, and a posted bulk TD is
/// stopped by a kernel task that never calls module text.
fn teardown(ctx: Context) {
    // Sinks outside the USB stack (a module's block disk) go first: a
    // request still running waits on this context's transfers.
    narf_bus::module_context_retired(ctx.owner, ctx.token);
    if let Some(index) = ctx.serial {
        PORTS
            .lock()
            .retain(|p| !(p.owner == ctx.owner && p.token == ctx.token));
        if ctx.serial_acm {
            crate::cdc_acm_bridge::unregister_tty_acm(index as usize);
        } else {
            devfs_bridge::unregister_tty_usb(index as usize);
        }
    }
    for (_, node) in ctx.video {
        crate::module_video::retire(ctx.owner, ctx.token, node);
    }
    for urb in ctx.urbs {
        if let State::Pending(Pending::Bulk { receipt, isoch, .. }) = urb.state {
            let device = Arc::clone(&ctx.device);
            narf_scheduler::spawn(async move {
                // An error leaves the endpoint terminally busy, which is the
                // xHCI layer's own fail-closed rule; nothing else to do.
                let _ = stop_td(&device, &receipt, isoch).await;
            });
        }
    }
}

/// Stop one posted bulk or isochronous TD.
async fn stop_td(device: &USBDevice, receipt: &BulkToken, isoch: bool) -> Result<(), UsbError> {
    if isoch {
        device.stop_isoch(receipt).await
    } else {
        device.stop_bulk(receipt).await
    }
}

// ── Reset over a system sleep (`crate::reset_resume`) ───────────────

fn pending(ctx: &Context) -> bool {
    ctx.urbs
        .iter()
        .any(|u| matches!(&u.state, State::Pending(p) if !matches!(p, Pending::Waking)))
}

/// The module that drives the device behind `token`.
pub(crate) fn owner(token: u64) -> Option<u64> {
    let contexts = CONTEXTS.lock();
    let ctx = contexts.iter().find(|c| c.token == token);
    ctx.map(|c| c.owner)
}

/// Whether the module that drives the device behind `token` can go on after a
/// reset. A request that still runs would be lost, and an alternate setting is
/// the module's own to select again, so with either it cannot.
pub(crate) fn reset_resumes(token: u64) -> bool {
    let owner = {
        let contexts = CONTEXTS.lock();
        let ctx = contexts.iter().find(|c| c.token == token);
        ctx.filter(|c| c.alt_settings.is_empty())
            .filter(|c| !pending(c))
            .map(|c| c.owner)
    };
    owner.is_some_and(crate::class_registry::module_reset_resumes)
}

/// The device behind `token` was reset, addressed and configured again: set its
/// endpoints up as they were, and remember to tell the module.
pub(crate) async fn reset_resume(token: u64) -> Result<(), i32> {
    let (owner, device, endpoints) = {
        let contexts = CONTEXTS.lock();
        let ctx = contexts.iter().find(|c| c.token == token).ok_or(ENODEV)?;
        (ctx.owner, Arc::clone(&ctx.device), ctx.configured.clone())
    };
    if !endpoints.is_empty() {
        device
            .configure_endpoints(&endpoints)
            .await
            .map_err(errno)?;
    }
    let mut contexts = CONTEXTS.lock();
    let ctx = find(&mut contexts, owner, token)?;
    ctx.armed.clear();
    ctx.reset = true;
    Ok(())
}

// ── Runtime PM (`crate::usb_power`) ─────────────────────────────────

/// The controller and the slot of the device behind `token`.
fn place(token: u64) -> (u8, u8) {
    let [_, _, _, _, _, _, controller, slot] = token.to_be_bytes();
    (controller, slot)
}

/// What the module that drives the device behind `token` says about an
/// autosuspend. A pending request counts as a use of the device.
pub(crate) fn autosuspend(token: u64) -> DriverPm {
    let found = {
        let contexts = CONTEXTS.lock();
        let ctx = contexts.iter().find(|c| c.token == token);
        ctx.map(|c| (c.owner, c.usage == 0 && !pending(c), c.needs_remote_wakeup))
    };
    match found {
        Some((owner, idle, needs_remote_wakeup)) if registry::module_autosuspends(owner) => {
            DriverPm {
                idle,
                needs_remote_wakeup,
                reset_resume: reset_resumes(token),
            }
        }
        _ => DriverPm::ACTIVE,
    }
}

/// `usb_mark_last_busy`: the device's idle time starts anew.
fn mark_last_busy(token: u64) {
    let (controller, slot) = place(token);
    if let Some((hub, port)) = crate::usb_power::hub_port_of(controller, slot) {
        crate::attach::mark_port_activity(controller, hub, port);
    }
}

/// Count a user of the device.
fn hold_awake(owner: u64, token: u64) -> Result<(), i32> {
    let mut contexts = CONTEXTS.lock();
    let ctx = find(&mut contexts, owner, token)?;
    ctx.usage = ctx.usage.checked_add(1).ok_or(EOVERFLOW)?;
    Ok(())
}

/// Wake the device for a user that [`hold_awake`] counts: whether it was reset
/// for that. After an error it counts no longer.
async fn wake(owner: u64, token: u64) -> Result<bool, i32> {
    let (controller, slot) = place(token);
    if let Some(dev) = crate::usbdev::find(controller, slot) {
        crate::usb_power::autoresume(&dev).await;
    }
    if crate::usb_power::is_suspended(controller, slot) {
        let _ = autopm_put(owner, token);
        return Err(EHOSTUNREACH);
    }
    if !context_live(owner, token) {
        return Err(ENODEV);
    }
    Ok(take_reset(owner, token))
}

fn autopm_get(owner: u64, token: u64, done: Completion) -> Result<u64, i32> {
    let id = {
        let mut contexts = CONTEXTS.lock();
        let ctx = find(&mut contexts, owner, token)?;
        if ctx.urbs.len() >= MAX_URBS {
            return Err(ENOSPC);
        }
        let id = next_urb_id()?;
        ctx.usage = ctx.usage.checked_add(1).ok_or(EOVERFLOW)?;
        ctx.urbs.push(Urb {
            id,
            endpoint: 0,
            state: State::Pending(Pending::Waking),
            done,
        });
        id
    };
    narf_scheduler::spawn(async move {
        let (status, was_reset) = match wake(owner, token).await {
            Ok(was_reset) => (0, was_reset),
            Err(e) => (e, false),
        };
        finish(owner, token, id, status, usize::from(was_reset), Vec::new()).await;
    });
    Ok(id)
}

fn autopm_get_now(owner: u64, token: u64) -> i32 {
    if let Err(e) = hold_awake(owner, token) {
        return e;
    }
    let (controller, slot) = place(token);
    if !crate::usb_power::is_down(controller, slot) {
        return i32::from(take_reset(owner, token));
    }
    // The resume polls its controller by itself, as every xHCI wait.
    let woken = narf_scheduler::block_on_spin(alloc::boxed::Box::pin(wake(owner, token)));
    woken.map_or_else(|e| e, i32::from)
}

fn autopm_put(owner: u64, token: u64) -> i32 {
    {
        let mut contexts = CONTEXTS.lock();
        let Ok(ctx) = find(&mut contexts, owner, token) else {
            return ENODEV;
        };
        let Some(usage) = ctx.usage.checked_sub(1) else {
            return EINVAL;
        };
        ctx.usage = usage;
    }
    mark_last_busy(token);
    0
}

fn needs_remote_wakeup(owner: u64, token: u64, on: bool) -> i32 {
    match find(&mut CONTEXTS.lock(), owner, token) {
        Ok(ctx) => {
            ctx.needs_remote_wakeup = on;
            0
        }
        Err(e) => e,
    }
}

/// An error for a request to a device that runtime PM has suspended. Its driver
/// has to use [`autopm_get`] first.
fn awake(token: u64) -> Result<(), i32> {
    let (controller, slot) = place(token);
    if crate::usb_power::is_suspended(controller, slot) {
        Err(EHOSTUNREACH)
    } else {
        Ok(())
    }
}

fn take_reset(owner: u64, token: u64) -> bool {
    find(&mut CONTEXTS.lock(), owner, token).is_ok_and(|ctx| core::mem::take(&mut ctx.reset))
}

/// The device's driver is one binder for all of its interfaces, so one that it
/// holds stands for them all.
fn rebind(owner: u64, token: u64) {
    if !context_live(owner, token) {
        return;
    }
    let (controller, slot) = place(token);
    if let Some(dev) = crate::usbdev::find(controller, slot) {
        let held = |(iface, owner): (u8, Owner)| match owner {
            Owner::Driver("usbhid" | "usbkbd") | Owner::File(_) => None,
            Owner::Driver(_) => Some(iface),
        };
        if let Some(iface) = dev.claims().into_iter().find_map(held) {
            crate::usb_authorization::rebind_driver(&dev, iface);
        }
    }
}

// ── Datapath hooks ──────────────────────────────────────────────────

fn config_descriptor(owner: u64, token: u64, out: &mut [u8]) -> (i32, usize) {
    let mut contexts = CONTEXTS.lock();
    let ctx = match find(&mut contexts, owner, token) {
        Ok(ctx) => ctx,
        Err(e) => return (e, 0),
    };
    let len = ctx.config.len();
    if out.len() < len {
        return (ENOBUFS, len);
    }
    out[..len].copy_from_slice(&ctx.config);
    (0, len)
}

/// Find endpoint `address` in a configuration descriptor and derive its
/// xHCI configuration from the descriptor's own attributes.
pub(crate) fn endpoint_from_config(config: &[u8], address: u8) -> Result<EndpointConfig, i32> {
    let mut offset = 0usize;
    while offset + 2 <= config.len() {
        let len = config[offset] as usize;
        if len < 2 || offset + len > config.len() {
            break;
        }
        let d = &config[offset..offset + len];
        if d[1] == 0x05 && len >= 7 && d[2] == address {
            let is_in = address & 0x80 != 0;
            let kind = match (d[3] & 0x03, is_in) {
                (2, true) => EndpointKind::BulkIn,
                (2, false) => EndpointKind::BulkOut,
                (3, true) => EndpointKind::InterruptIn,
                (3, false) => EndpointKind::InterruptOut,
                _ => return Err(EOPNOTSUPP),
            };
            return Ok(EndpointConfig {
                ep_addr: address,
                max_packet: u16::from_le_bytes([d[4], d[5]]) & 0x07ff,
                kind,
                interval: match kind {
                    EndpointKind::BulkIn | EndpointKind::BulkOut => 0,
                    _ => d[6],
                },

                companion: None,
            });
        }
        offset += len;
    }
    Err(EINVAL)
}

fn configure(owner: u64, token: u64, endpoints: &[u8], done: Completion) -> Result<u64, i32> {
    awake(token)?;
    let (id, device, eps) = {
        let mut contexts = CONTEXTS.lock();
        let ctx = find(&mut contexts, owner, token)?;
        if ctx.urbs.len() >= MAX_URBS {
            return Err(ENOSPC);
        }
        let mut eps = Vec::with_capacity(endpoints.len());
        for (i, &address) in endpoints.iter().enumerate() {
            if address & 0x0f == 0 || endpoints[..i].contains(&address) {
                return Err(EINVAL);
            }
            eps.push(endpoint_from_config(&ctx.config, address)?);
        }
        let id = next_urb_id()?;
        ctx.urbs.push(Urb {
            id,
            endpoint: 0,
            state: State::Pending(Pending::Future),
            done,
        });
        (id, Arc::clone(&ctx.device), eps)
    };
    narf_scheduler::spawn(async move {
        let status = match device.configure_endpoints(&eps).await {
            Ok(()) => {
                if let Ok(ctx) = find(&mut CONTEXTS.lock(), owner, token) {
                    for ep in &eps {
                        ctx.configured.retain(|c| c.ep_addr != ep.ep_addr);
                        ctx.armed
                            .retain(|&(dci, _)| dci != crate::bulk::dci_for(ep.ep_addr));
                        ctx.configured.push(*ep);
                    }
                }
                0
            }
            Err(e) => errno(e),
        };
        finish(owner, token, id, status, 0, Vec::new()).await;
    });
    Ok(id)
}

/// Standard `SET_INTERFACE` (USB 2.0 §9.4.10).
const STD_REQ_SET_INTERFACE: u8 = 0x0B;
/// Host-to-device, standard, interface recipient.
const RT_STD_TO_INTERFACE: u8 = 0x01;

/// The endpoints of alternate setting `alt` of interface `iface`, derived
/// from the configuration descriptor's own attributes. Unlike
/// [`endpoint_from_config`], this is how a module reaches an isochronous
/// endpoint: an endpoint address repeats across a streaming interface's
/// alternate settings with a different `wMaxPacketSize` each (UVC, UAC), so
/// the address alone does not name one descriptor. An isochronous
/// `wMaxPacketSize` keeps its high-bandwidth multiplier bits (12:11) for the
/// xHCI endpoint context, as the built-in UVC binder passes it.
/// `-EINVAL` when the configuration has no such alternate setting;
/// `-EOPNOTSUPP` for an isochronous OUT endpoint, which modules cannot drive.
pub(crate) fn endpoints_for_alt(
    config: &[u8],
    iface: u8,
    alt: u8,
) -> Result<Vec<EndpointConfig>, i32> {
    let mut found = false;
    let mut inside = false;
    let mut eps = Vec::new();
    let mut offset = 0usize;
    while offset + 2 <= config.len() {
        let len = config[offset] as usize;
        if len < 2 || offset + len > config.len() {
            break;
        }
        let d = &config[offset..offset + len];
        match d[1] {
            0x04 if len >= 9 => {
                inside = d[2] == iface && d[3] == alt;
                found |= inside;
            }
            0x05 if len >= 7 && inside => {
                let address = d[2];
                let is_in = address & 0x80 != 0;
                let raw = u16::from_le_bytes([d[4], d[5]]);
                let (kind, max_packet) = match (d[3] & 0x03, is_in) {
                    (1, true) => (EndpointKind::IsochIn, raw & 0x1fff),
                    (1, false) => return Err(EOPNOTSUPP),
                    (2, true) => (EndpointKind::BulkIn, raw & 0x07ff),
                    (2, false) => (EndpointKind::BulkOut, raw & 0x07ff),
                    (3, true) => (EndpointKind::InterruptIn, raw & 0x07ff),
                    (3, false) => (EndpointKind::InterruptOut, raw & 0x07ff),
                    _ => return Err(EINVAL),
                };
                eps.push(EndpointConfig {
                    ep_addr: address,
                    max_packet,
                    kind,
                    interval: match kind {
                        EndpointKind::BulkIn | EndpointKind::BulkOut => 0,
                        _ => d[6],
                    },
                    companion: crate::xhci::companion_after(config, offset),
                });
            }
            _ => {}
        }
        offset += len;
    }
    if found {
        Ok(eps)
    } else {
        Err(EINVAL)
    }
}

/// Select alternate setting `alt` of interface `iface` (Linux
/// `usb_set_interface`): drop the endpoints the interface's previous
/// alternate setting configured, configure the new setting's endpoints from
/// the descriptor, then send `SET_INTERFACE`. Refused with `-EBUSY` while a
/// request is still pending on one of the endpoints being dropped.
fn set_interface(owner: u64, token: u64, iface: u8, alt: u8, done: Completion) -> Result<u64, i32> {
    awake(token)?;
    let (id, device, old, new) = {
        let mut contexts = CONTEXTS.lock();
        let ctx = find(&mut contexts, owner, token)?;
        if ctx.urbs.len() >= MAX_URBS {
            return Err(ENOSPC);
        }
        let new = endpoints_for_alt(&ctx.config, iface, alt)?;
        let old: Vec<u8> = ctx
            .alt_settings
            .iter()
            .find(|(i, _, _)| *i == iface)
            .map(|(_, _, eps)| eps.clone())
            .unwrap_or_default();
        let busy = ctx.urbs.iter().any(|u| {
            u.endpoint != 0 && old.contains(&u.endpoint) && matches!(u.state, State::Pending(_))
        });
        // An endpoint configured outside this interface (plain `configure`)
        // is not this request's to replace.
        let foreign = new.iter().any(|ep| {
            !old.contains(&ep.ep_addr) && ctx.configured.iter().any(|c| c.ep_addr == ep.ep_addr)
        });
        if busy || foreign {
            return Err(EBUSY);
        }
        let id = next_urb_id()?;
        ctx.urbs.push(Urb {
            id,
            endpoint: 0,
            state: State::Pending(Pending::Future),
            done,
        });
        (id, Arc::clone(&ctx.device), old, new)
    };
    narf_scheduler::spawn(async move {
        let status = set_interface_task(&device, owner, token, iface, alt, &old, &new).await;
        finish(owner, token, id, status, 0, Vec::new()).await;
    });
    Ok(id)
}

async fn set_interface_task(
    device: &USBDevice,
    owner: u64,
    token: u64,
    iface: u8,
    alt: u8,
    old: &[u8],
    new: &[EndpointConfig],
) -> i32 {
    if !old.is_empty() {
        let dcis: Vec<u8> = old.iter().map(|&a| crate::bulk::dci_for(a)).collect();
        if let Err(e) = device.drop_endpoints(&dcis).await {
            return errno(e);
        }
        if let Ok(ctx) = find(&mut CONTEXTS.lock(), owner, token) {
            ctx.configured.retain(|c| !old.contains(&c.ep_addr));
            ctx.armed.retain(|&(dci, _)| !dcis.contains(&dci));
            ctx.alt_settings.retain(|(i, _, _)| *i != iface);
            // The next requests may be for less.
            ctx.scratch = Vec::new();
        }
    }
    if !new.is_empty() {
        if let Err(e) = device.configure_endpoints(new).await {
            return errno(e);
        }
    }
    if let Ok(ctx) = find(&mut CONTEXTS.lock(), owner, token) {
        ctx.configured.extend_from_slice(new);
        ctx.alt_settings
            .push((iface, alt, new.iter().map(|ep| ep.ep_addr).collect()));
    }
    match device
        .control_out_within(
            RT_STD_TO_INTERFACE,
            STD_REQ_SET_INTERFACE,
            u16::from(alt),
            u16::from(iface),
            &[],
            crate::control::SET_TIMEOUT_MS,
        )
        .await
    {
        Ok(_) => 0,
        Err(e) => errno(e),
    }
}

/// The endpoint whose halt the request `setup` clears.
pub(crate) fn cleared_endpoint(setup: &[u8; 8]) -> Option<u8> {
    const REQUEST: u8 = crate::control::REQ_CLEAR_FEATURE;
    match *setup {
        [0x02, REQUEST, 0, 0, address, 0, 0, 0] => Some(address),
        _ => None,
    }
}

/// Start `endpoint` anew at the controller, as `xhci_endpoint_reset` of Linux does
/// once its halt has been cleared: the camera or other device counts its packets
/// from the start again.
async fn restart(device: &USBDevice, endpoint: EndpointConfig) -> Result<(), UsbError> {
    let dci = crate::bulk::dci_for(endpoint.ep_addr);
    device.drop_endpoints(&[dci]).await?;
    device.configure_endpoints(&[endpoint]).await?;
    Ok(())
}

fn control(
    owner: u64,
    token: u64,
    setup: [u8; 8],
    data: &[u8],
    timeout_ms: Option<u32>,
    done: Completion,
) -> Result<u64, i32> {
    let [bm_request_type, b_request, v0, v1, i0, i1, l0, l1] = setup;
    let w_length = usize::from(u16::from_le_bytes([l0, l1]));
    let is_in = bm_request_type & 0x80 != 0;
    if w_length > module_usb::MAX_TRANSFER
        || (is_in && !data.is_empty())
        || (!is_in && data.len() != w_length)
    {
        return Err(EINVAL);
    }
    // Standard, device-recipient SET_ADDRESS would desynchronise the
    // controller's slot state from the device.
    if bm_request_type & 0x7f == 0 && b_request == STD_REQ_SET_ADDRESS {
        return Err(EINVAL);
    }
    awake(token)?;
    let w_value = u16::from_le_bytes([v0, v1]);
    let w_index = u16::from_le_bytes([i0, i1]);
    let (id, device, cleared) = {
        let mut contexts = CONTEXTS.lock();
        let ctx = find(&mut contexts, owner, token)?;
        if ctx.urbs.len() >= MAX_URBS {
            return Err(ENOSPC);
        }
        let cleared = cleared_endpoint(&setup).and_then(|address| {
            let waiting =
                |urb: &Urb| urb.endpoint == address && matches!(urb.state, State::Pending(_));
            let bulk = |ep: &&EndpointConfig| {
                ep.ep_addr == address
                    && matches!(ep.kind, EndpointKind::BulkIn | EndpointKind::BulkOut)
            };
            let idle = !ctx.urbs.iter().any(waiting);
            ctx.configured.iter().find(bulk).copied().filter(|_| idle)
        });
        let id = next_urb_id()?;
        ctx.urbs.push(Urb {
            id,
            endpoint: 0,
            state: State::Pending(Pending::Future),
            done,
        });
        (id, Arc::clone(&ctx.device), cleared)
    };
    let out = data.to_vec();
    narf_scheduler::spawn(async move {
        if is_in {
            let mut buf = vec![0u8; w_length];
            let (kind, buffer) = (bm_request_type, &mut buf);
            let read = match timeout_ms {
                Some(limit) => {
                    let read =
                        device.control_in_within(kind, b_request, w_value, w_index, buffer, limit);
                    read.await
                }
                None => {
                    let read = device.control_in(kind, b_request, w_value, w_index, buffer);
                    read.await
                }
            };
            match read {
                Ok(n) => {
                    buf.truncate(n.min(w_length));
                    let actual = buf.len();
                    finish(owner, token, id, 0, actual, buf).await;
                }
                Err(e) => finish(owner, token, id, errno(e), 0, Vec::new()).await,
            }
        } else {
            let kind = bm_request_type;
            let sent = match timeout_ms {
                Some(limit) => {
                    let sent =
                        device.control_out_within(kind, b_request, w_value, w_index, &out, limit);
                    sent.await
                }
                None => {
                    let sent = device.control_out(kind, b_request, w_value, w_index, &out);
                    sent.await
                }
            };
            match sent {
                Ok(n) => {
                    let restarted = match cleared {
                        Some(endpoint) => restart(&device, endpoint).await,
                        None => Ok(()),
                    };
                    let status = restarted.map_or_else(errno, |()| 0);
                    finish(owner, token, id, status, n, Vec::new()).await;
                }
                Err(e) => finish(owner, token, id, errno(e), 0, Vec::new()).await,
            }
        }
    });
    Ok(id)
}

fn transfer(
    owner: u64,
    token: u64,
    endpoint: u8,
    data: &[u8],
    len: usize,
    done: Completion,
) -> Result<u64, i32> {
    let is_in = endpoint & 0x80 != 0;
    if (is_in && !data.is_empty()) || (!is_in && data.len() != len) {
        return Err(EINVAL);
    }
    awake(token)?;
    let (id, start_pump, controller) = {
        let mut contexts = CONTEXTS.lock();
        let ctx = find(&mut contexts, owner, token)?;
        if ctx.urbs.len() >= MAX_URBS {
            return Err(ENOSPC);
        }
        let ep = *ctx
            .configured
            .iter()
            .find(|c| c.ep_addr == endpoint)
            .ok_or(EINVAL)?;
        if ep.kind != EndpointKind::IsochIn && len > module_usb::MAX_TRANSFER {
            return Err(EINVAL);
        }
        if is_in && room(&mut ctx.scratch, len).is_none() {
            return Err(ENOMEM);
        }
        let dci = crate::bulk::dci_for(endpoint);
        // Allocate the id before posting anything, so no failure can leave a
        // TD posted without a request that owns it.
        let id = next_urb_id()?;
        let pending = match ep.kind {
            EndpointKind::BulkIn => Pending::Bulk {
                receipt: ctx.device.begin_bulk_in(dci, len).map_err(errno)?,
                is_in: true,
                len,
                isoch: false,
            },
            EndpointKind::BulkOut => Pending::Bulk {
                receipt: ctx.device.begin_bulk_out(dci, data).map_err(errno)?,
                is_in: false,
                len,
                isoch: false,
            },
            // One TD per service interval. The xHCI layer bounds how many
            // may be in flight on the endpoint (its isoch pipeline depth)
            // and refuses a request past that with -EBUSY.
            EndpointKind::IsochIn => Pending::Bulk {
                receipt: ctx.device.begin_isoch_in(dci, len).map_err(errno)?,
                is_in: true,
                len,
                isoch: true,
            },
            EndpointKind::InterruptIn => {
                let busy = ctx.urbs.iter().any(|u| {
                matches!(u.state, State::Pending(Pending::InterruptIn { dci: d, .. }) if d == dci)
            });
                if busy {
                    return Err(EBUSY);
                }
                match ctx.armed.iter().find(|&&(d, _)| d == dci) {
                    Some(&(_, armed)) if armed != len => return Err(EINVAL),
                    Some(_) => {}
                    None => {
                        ctx.device
                            .arm_interrupt_in(dci, len as u32)
                            .map_err(errno)?;
                        ctx.armed.push((dci, len));
                    }
                }
                Pending::InterruptIn { dci, len }
            }
            EndpointKind::InterruptOut => {
                let busy = ctx.urbs.iter().any(|u| {
                matches!(u.state, State::Pending(Pending::InterruptOut { dci: d, .. }) if d == dci)
            });
                if busy {
                    return Err(EBUSY);
                }
                ctx.device.arm_interrupt_out(dci, data).map_err(errno)?;
                Pending::InterruptOut { dci, len }
            }
            EndpointKind::IsochOut => return Err(EOPNOTSUPP),
        };
        ctx.urbs.push(Urb {
            id,
            endpoint,
            state: State::Pending(pending),
            done,
        });
        let start_pump = !ctx.pump_running;
        ctx.pump_running = true;
        (id, start_pump, ctx.device.controller_id())
    };
    // Spawn outside the IRQ-safe context lock.
    if start_pump {
        crate::giveback::spawn_giveback(controller, pump(owner, token));
    }
    Ok(id)
}

/// Record a future's terminal result and fire its completion callback. The
/// result comes first: the module may poll for it in the upcall that the
/// callback waits for.
async fn finish(owner: u64, token: u64, id: u64, status: i32, actual: usize, data: Vec<u8>) {
    let done = {
        let mut contexts = CONTEXTS.lock();
        let Ok(ctx) = find(&mut contexts, owner, token) else {
            return; // Retired while in flight: nobody left to tell.
        };
        let Some(urb) = ctx.urbs.iter_mut().find(|u| u.id == id) else {
            return;
        };
        urb.state = State::Done {
            status,
            actual,
            data,
        };
        urb.done
    };
    fire_in_turn(owner, token, done).await;
}

/// `len` bytes to receive in, of a buffer that the requests of a device share: what is
/// pending is looked at many times before something is there. `None` without memory for
/// them.
fn room(scratch: &mut Vec<u8>, len: usize) -> Option<&mut [u8]> {
    if let Some(more) = len.checked_sub(scratch.len()) {
        scratch.try_reserve_exact(more).ok()?;
        scratch.resize(len, 0);
    }
    scratch.get_mut(..len)
}

/// The end of an IN request with `n` bytes at the start of `bytes`.
fn received(bytes: &[u8], n: usize) -> (i32, usize, Vec<u8>) {
    let bytes = bytes.get(..n).unwrap_or(bytes);
    let mut data = Vec::new();
    if data.try_reserve_exact(bytes.len()).is_err() {
        return (ENOMEM, 0, data);
    }
    data.extend_from_slice(bytes);
    (0, n, data)
}

/// Poll one pending bulk/interrupt request once. `Some((status, actual,
/// data))` once it is terminal. Futures and stopping receipts are driven
/// elsewhere and report `None` here.
fn poll_pending(
    device: &USBDevice,
    pending: &Pending,
    scratch: &mut Vec<u8>,
) -> Option<(i32, usize, Vec<u8>)> {
    match pending {
        Pending::Bulk {
            receipt,
            is_in,
            len,
            isoch,
        } => {
            if *is_in {
                let buf = room(scratch, *len)?;
                let polled = if *isoch {
                    device.poll_isoch_in(receipt, buf)
                } else {
                    device.poll_bulk_in(receipt, buf)
                };
                match polled {
                    Ok(Some(n)) => Some(received(buf, n)),
                    Ok(None) => None,
                    Err(e) => Some((errno(e), 0, Vec::new())),
                }
            } else {
                match device.poll_bulk_out(receipt) {
                    Ok(Some(n)) => Some((0, n, Vec::new())),
                    Ok(None) => None,
                    Err(e) => Some((errno(e), 0, Vec::new())),
                }
            }
        }
        Pending::InterruptIn { dci, len } => {
            let buf = room(scratch, *len)?;
            match device.poll_interrupt_in(*dci, buf) {
                Ok(Some(n)) => Some(received(buf, n)),
                Ok(None) => None,
                Err(e) => Some((errno(e), 0, Vec::new())),
            }
        }
        Pending::InterruptOut { dci, len } => match device.poll_interrupt_out(*dci, *len as u32) {
            Ok(Some(n)) => Some((0, n, Vec::new())),
            Ok(None) => None,
            Err(e) => Some((errno(e), 0, Vec::new())),
        },
        Pending::Future | Pending::Waking | Pending::Stopping => None,
    }
}

/// Poll one context's bulk/interrupt requests once. Returns the completions
/// to fire and whether anything is still pending.
fn pump_once(owner: u64, token: u64) -> Option<(Vec<Completion>, bool)> {
    let mut contexts = CONTEXTS.lock();
    let ctx = find(&mut contexts, owner, token).ok()?;
    let mut fired = Vec::new();
    let mut failed = Vec::new();
    let mut still_pending = false;
    let device = Arc::clone(&ctx.device);
    let scratch = &mut ctx.scratch;
    for urb in ctx.urbs.iter_mut() {
        let State::Pending(pending) = &urb.state else {
            continue;
        };
        let result = match pending {
            Pending::Future | Pending::Waking | Pending::Stopping => continue,
            pending => poll_pending(&device, pending, scratch),
        };
        match result {
            Some((status, actual, data)) => {
                let done = State::Done {
                    status,
                    actual,
                    data,
                };
                let ended = core::mem::replace(&mut urb.state, done);
                failed.extend(failed_isoch(ended, status));
                fired.push(urb.done);
            }
            None => still_pending = true,
        }
    }
    if !still_pending {
        ctx.pump_running = false;
    }
    drop(contexts);
    for receipt in failed {
        retire_isoch(&device, receipt);
    }
    Some((fired, still_pending))
}

/// The receipt of an isochronous TD that ended with the error `status`.
fn failed_isoch(ended: State, status: i32) -> Option<BulkToken> {
    match ended {
        State::Pending(Pending::Bulk {
            receipt,
            isoch: true,
            ..
        }) if status < 0 => Some(receipt),
        _ => None,
    }
}

/// Have the place of an isochronous TD that failed back for the next one. If the controller
/// is done with it there is nothing to stop.
fn retire_isoch(device: &Arc<USBDevice>, receipt: BulkToken) {
    let device = Arc::clone(device);
    narf_scheduler::spawn(async move {
        let _ = stop_td(&device, &receipt, true).await;
    });
}

/// Per-context completion pump. Runs while bulk/interrupt requests are
/// pending and exits when none are (the next submit restarts it) or when
/// the context is retired.
async fn pump(owner: u64, token: u64) {
    loop {
        let Some((fired, still_pending)) = pump_once(owner, token) else {
            return;
        };
        for done in fired {
            fire_in_turn(owner, token, done).await;
        }
        if !still_pending {
            return;
        }
        narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
    }
}

fn poll(owner: u64, token: u64, id: u64, out: &mut [u8]) -> (i32, usize) {
    let mut contexts = CONTEXTS.lock();
    let ctx = match find(&mut contexts, owner, token) {
        Ok(ctx) => ctx,
        Err(e) => return (e, 0),
    };
    let Some(index) = ctx.urbs.iter().position(|u| u.id == id) else {
        return (EINVAL, 0);
    };
    let State::Done {
        status,
        actual,
        data,
    } = &ctx.urbs[index].state
    else {
        return (EAGAIN, 0);
    };
    if data.len() > out.len() {
        return (ENOBUFS, data.len());
    }
    out[..data.len()].copy_from_slice(data);
    let (status, actual) = (*status, *actual);
    ctx.urbs.remove(index);
    (status, actual)
}

fn cancel(owner: u64, token: u64, id: u64) -> i32 {
    let (fire_now, stop) = {
        let mut contexts = CONTEXTS.lock();
        let ctx = match find(&mut contexts, owner, token) {
            Ok(ctx) => ctx,
            Err(e) => return e,
        };
        let device = Arc::clone(&ctx.device);
        let Some(urb) = ctx.urbs.iter_mut().find(|u| u.id == id) else {
            return EINVAL;
        };
        match &urb.state {
            State::Done { .. } | State::Pending(Pending::Stopping) => return 0,
            // A control/configure transfer and a staged interrupt-OUT TRB
            // run to their real completion; the module keeps polling.
            State::Pending(Pending::Future | Pending::Waking | Pending::InterruptOut { .. }) => {
                return EBUSY;
            }
            State::Pending(Pending::InterruptIn { .. }) => {
                // The armed TRB stays posted (a kernel page); the next
                // request on this endpoint waits on it again.
                urb.state = State::Done {
                    status: ECANCELED,
                    actual: 0,
                    data: Vec::new(),
                };
                (Some(urb.done), None)
            }
            State::Pending(Pending::Bulk { .. }) => {
                let State::Pending(Pending::Bulk { receipt, isoch, .. }) =
                    core::mem::replace(&mut urb.state, State::Pending(Pending::Stopping))
                else {
                    unreachable!("matched Bulk above");
                };
                (None, Some((device, receipt, isoch)))
            }
        }
    };
    if let Some(done) = fire_now {
        fire(owner, done);
    }
    if let Some((device, receipt, isoch)) = stop {
        narf_scheduler::spawn(async move {
            // A successful stop proves the TD retired without completing;
            // an OUT transfer may still have reached the device first.
            let status = match stop_td(&device, &receipt, isoch).await {
                Ok(()) => ECANCELED,
                Err(e) => errno(e),
            };
            finish(owner, token, id, status, 0, Vec::new()).await;
        });
    }
    0
}

// ── Module-backed serial node ───────────────────────────────────────

fn family(code: u32) -> Option<ChipFamily> {
    match code {
        0 => Some(ChipFamily::Ch341),
        1 => Some(ChipFamily::Ftdi),
        2 => Some(ChipFamily::Pl2303),
        3 => Some(ChipFamily::Cp210x),
        _ => None,
    }
}

/// Family code 4: CDC-ACM. Publishes a `/dev/ttyACM<N>`
/// node; the byte datapath is the module's, termios/modem
/// actuation runs through [`ModuleAcmTransport`].
const FAMILY_CDC_ACM: u32 = 4;

/// ttyACM bridge transport for a module-owned ACM function:
/// class requests issued kernel-side on the module's device
/// (EP0 is shared; the module owns bulk datapath). The
/// Comm interface + capabilities come from the same codec
/// walk the module probed with, over the context's config
/// descriptor — never from module-supplied values.
#[derive(Debug)]
struct ModuleAcmTransport {
    device: Arc<USBDevice>,
    comm_iface: u8,
    capabilities: crate::cdc_acm::AcmCapabilities,
}

impl ModuleAcmTransport {
    async fn class_out(
        &self,
        request: u8,
        value: u16,
        data: &[u8],
    ) -> Result<(), crate::cdc_acm_bridge::AcmError> {
        self.device
            .control_out(
                crate::cdc_acm::RT_HOST_TO_DEV_CLASS_IFACE,
                request,
                value,
                u16::from(self.comm_iface),
                data,
            )
            .await
            .map(|_| ())
            .map_err(|_| crate::cdc_acm_bridge::AcmError::Transfer)
    }
}

impl crate::cdc_acm_bridge::AcmTransport for ModuleAcmTransport {
    fn set_line_coding<'a>(
        &'a self,
        coding: crate::cdc_acm::LineCoding,
    ) -> crate::cdc_acm_bridge::AcmFuture<'a> {
        alloc::boxed::Box::pin(async move {
            self.class_out(crate::cdc_acm::REQ_SET_LINE_CODING, 0, &coding.encode())
                .await
        })
    }
    fn set_control_lines<'a>(
        &'a self,
        dtr: bool,
        rts: bool,
    ) -> crate::cdc_acm_bridge::AcmFuture<'a> {
        let mut state = 0u16;
        if dtr {
            state |= crate::cdc_acm::CTRL_DTR;
        }
        if rts {
            state |= crate::cdc_acm::CTRL_RTS;
        }
        alloc::boxed::Box::pin(async move {
            self.class_out(crate::cdc_acm::REQ_SET_CONTROL_LINE_STATE, state, &[])
                .await
        })
    }
    fn send_break<'a>(&'a self, duration_ms: u16) -> crate::cdc_acm_bridge::AcmFuture<'a> {
        alloc::boxed::Box::pin(async move {
            if !self.capabilities.send_break {
                return Err(crate::cdc_acm_bridge::AcmError::Unsupported);
            }
            self.class_out(crate::cdc_acm::REQ_SEND_BREAK, duration_ms, &[])
                .await
        })
    }
}

fn serial_register(owner: u64, token: u64, code: u32, kick: Completion) -> Result<u32, i32> {
    let acm = code == FAMILY_CDC_ACM;
    let chip = if acm {
        None
    } else {
        Some(family(code).ok_or(EINVAL)?)
    };
    let (device, config) = {
        let mut contexts = CONTEXTS.lock();
        let ctx = find(&mut contexts, owner, token)?;
        if ctx.serial.is_some() {
            return Err(EBUSY);
        }
        (Arc::clone(&ctx.device), ctx.config.clone())
    };
    // Publish outside the context lock (the devfs registries
    // have their own). For ACM the function must parse under
    // the shared codec acceptance rule, or no node is made.
    let index = if acm {
        let f = narf_drivers_usb_cdc_acm::codec::find_function(&config).ok_or(EINVAL)?;
        crate::cdc_acm_bridge::register_tty_acm(Arc::new(ModuleAcmTransport {
            device,
            comm_iface: f.comm_iface,
            capabilities: f.capabilities,
        }))
    } else {
        devfs_bridge::register_tty_usb(chip.expect("vendor family"))
    };
    let withdraw = |index: usize| {
        if acm {
            crate::cdc_acm_bridge::unregister_tty_acm(index);
        } else {
            devfs_bridge::unregister_tty_usb(index);
        }
    };
    let Ok(index32) = u32::try_from(index) else {
        withdraw(index);
        return Err(ENOSPC);
    };
    let claimed = {
        let mut contexts = CONTEXTS.lock();
        match find(&mut contexts, owner, token) {
            Ok(ctx) if ctx.serial.is_none() => {
                ctx.serial = Some(index32);
                ctx.serial_acm = acm;
                PORTS.lock().push(ModulePort {
                    index: index32,
                    acm,
                    owner,
                    token,
                    kick,
                });
                Ok(index32)
            }
            Ok(_) => Err(EBUSY),
            Err(e) => Err(e),
        }
    };
    if claimed.is_err() {
        // Retired or raced while publishing: withdraw the node again.
        withdraw(index);
    }
    claimed
}

/// Returns whether the owned node is a ttyACM.
fn owned_port(owner: u64, token: u64, port: u32) -> Result<bool, i32> {
    let mut contexts = CONTEXTS.lock();
    let ctx = find(&mut contexts, owner, token)?;
    if ctx.serial != Some(port) {
        return Err(EINVAL);
    }
    Ok(ctx.serial_acm)
}

fn serial_tx(owner: u64, token: u64, port: u32, out: &mut [u8]) -> Result<usize, i32> {
    if owned_port(owner, token, port)? {
        // ttyACM: peek/skip discipline, TCXONC-stopped reads empty.
        let n = crate::cdc_acm_bridge::tx_peek(port as usize, out);
        crate::cdc_acm_bridge::tx_skip(port as usize, n);
        return Ok(n);
    }
    let node = devfs_bridge::get_port(port as usize).ok_or(ENODEV)?;
    let mut node = node.lock();
    if node.tx_stopped {
        return Ok(0);
    }
    Ok(node.tx.pop(out))
}

fn serial_rx(owner: u64, token: u64, port: u32, data: &[u8]) -> Result<usize, i32> {
    if owned_port(owner, token, port)? {
        return Ok(crate::cdc_acm_bridge::feed_rx(port as usize, data));
    }
    let node = devfs_bridge::get_port(port as usize).ok_or(ENODEV)?;
    let pushed = node.lock().rx.push(data);
    Ok(pushed)
}

/// A writer queued bytes on a serial node (`acm` selects the
/// ttyACM index namespace). If a module owns that node, run
/// its kick callback (task context, module gate). Called by
/// the devfs node after it released its own lock.
pub(crate) fn serial_kick(index: usize, acm: bool) {
    let kick = PORTS
        .lock()
        .iter()
        .find(|p| p.index as usize == index && p.acm == acm)
        .map(|p| (p.owner, p.kick));
    if let Some((owner, kick)) = kick {
        fire(owner, kick);
    }
}

/// One step of [`wait`]: `Some(rc)` once the request is terminal (0) or
/// can no longer be waited on, `None` while it is pending.
fn wait_step(owner: u64, token: u64, id: u64) -> Option<i32> {
    let mut contexts = CONTEXTS.lock();
    let ctx = match find(&mut contexts, owner, token) {
        Ok(ctx) => ctx,
        Err(e) => return Some(e),
    };
    let device = Arc::clone(&ctx.device);
    let Some(urb) = ctx.urbs.iter_mut().find(|u| u.id == id) else {
        return Some(EINVAL);
    };
    let State::Pending(pending) = &urb.state else {
        return Some(0);
    };
    let (status, actual, data) = poll_pending(&device, pending, &mut ctx.scratch)?;
    let done = State::Done {
        status,
        actual,
        data,
    };
    let ended = core::mem::replace(&mut urb.state, done);
    drop(contexts);
    if let Some(receipt) = failed_isoch(ended, status) {
        retire_isoch(&device, receipt);
    }
    Some(0)
}

fn wait(owner: u64, token: u64, id: u64, timeout_ns: u64) -> i32 {
    {
        let mut contexts = CONTEXTS.lock();
        let ctx = match find(&mut contexts, owner, token) {
            Ok(ctx) => ctx,
            Err(e) => return e,
        };
        let Some(urb) = ctx.urbs.iter().find(|u| u.id == id) else {
            return EINVAL;
        };
        // A request with a callback is reported through it; waiting here
        // would swallow that or re-enter the module.
        if urb.done.callback.is_some() {
            return EINVAL;
        }
        match urb.state {
            State::Done { .. } => return 0,
            // Control/configure futures and bulk stops run in kernel tasks;
            // an inline wait cannot drive them.
            State::Pending(Pending::Future | Pending::Waking) => return EOPNOTSUPP,
            State::Pending(Pending::Stopping) => return EBUSY,
            State::Pending(_) => {}
        }
    }
    let mut rc = ETIMEDOUT;
    let finished = narf_scheduler::responsive_spin_until(
        || match wait_step(owner, token, id) {
            Some(result) => {
                rc = result;
                true
            }
            None => false,
        },
        narf_time::Deadline::after_ns(timeout_ns),
    );
    if finished {
        rc
    } else {
        ETIMEDOUT
    }
}

// ── Module-backed video node ────────────────────────────────────────

fn video_register(owner: u64, token: u64, vs_iface: u8, event: Completion) -> Result<u32, i32> {
    let has_node = |ctx: &Context| ctx.video.iter().any(|(iface, _)| *iface == vs_iface);
    let (config, device) = {
        let mut contexts = CONTEXTS.lock();
        let ctx = find(&mut contexts, owner, token)?;
        if has_node(ctx) {
            return Err(EBUSY);
        }
        let device = &ctx.device;
        let slow = matches!(
            device.speed(),
            crate::xhci::PortSpeed::Low | crate::xhci::PortSpeed::Full
        );
        let (vendor, product) = (device.vendor_id(), device.product_id());
        // `bcdDevice`
        let place = (device.controller_id(), device.slot_id());
        let record = crate::usbdev::find(place.0, place.1);
        let (revision, bcd_usb) = record.map_or((0, 0), |r| (r.bcd_device(), r.bcd_usb()));
        let facts = crate::module_video::DeviceFacts {
            known: narf_drivers_video::uvc::quirks::lookup(vendor, product, revision),
            d4xx: narf_drivers_video::uvc::quirks::has_d4xx_metadata(vendor, product),
            place,
            ids: (vendor, product),
            high_speed: !slow,
            link: crate::uvc::link_of(device.speed(), bcd_usb),
            usb: Some(Arc::clone(device)),
        };
        (ctx.config.clone(), facts)
    };
    let node = crate::module_video::register(owner, token, &config, device, vs_iface, event)?;
    let mut contexts = CONTEXTS.lock();
    match find(&mut contexts, owner, token) {
        Ok(ctx) if !has_node(ctx) => {
            ctx.video.push((vs_iface, node));
            Ok(node)
        }
        // Retired, or a racing register won, while the node was built.
        result => {
            let error = result.err().unwrap_or(EBUSY);
            drop(contexts);
            crate::module_video::retire(owner, token, node);
            Err(error)
        }
    }
}

fn video_request(owner: u64, token: u64, node: u32) -> Result<[u32; 4], i32> {
    crate::module_video::request(owner, token, node)
}

fn video_done(owner: u64, token: u64, node: u32, seq: u32, status: i32) -> i32 {
    crate::module_video::done(owner, token, node, seq, status)
}

fn video_frame(owner: u64, token: u64, node: u32, info: VideoFrameInfo, data: &[u8]) -> i32 {
    crate::module_video::frame(owner, token, node, info, data)
}

fn video_header(
    owner: u64,
    token: u64,
    node: u32,
    when: u64,
    usb_frame: u16,
    header: &[u8],
) -> i32 {
    crate::module_video::header(owner, token, node, when, usb_frame, header)
}

fn video_log(owner: u64, token: u64, node: u32, named: bool, line: &str) -> i32 {
    crate::module_video::log(owner, token, node, named, line)
}

fn video_stats(
    owner: u64,
    token: u64,
    node: u32,
    words: &[u32; narf_bus::module_usb::VIDEO_STATS],
) -> i32 {
    crate::module_video::stats(owner, token, node, words)
}

fn frame_number(owner: u64, token: u64) -> i32 {
    let mut contexts = CONTEXTS.lock();
    match find(&mut contexts, owner, token) {
        Ok(ctx) => match ctx.device.controller() {
            Some(controller) => i32::from(controller.frame_number()),
            None => EOPNOTSUPP,
        },
        Err(e) => e,
    }
}

fn video_ctrl_request(owner: u64, token: u64, node: u32) -> Result<[u32; 6], i32> {
    crate::module_video::ctrl_request(owner, token, node)
}

fn video_ctrl_data(owner: u64, token: u64, node: u32, seq: u32, out: &mut [u8]) -> Result<(), i32> {
    crate::module_video::ctrl_data(owner, token, node, seq, out)
}

fn video_ctrl_done(owner: u64, token: u64, node: u32, seq: u32, status: i32, data: &[u8]) -> i32 {
    crate::module_video::ctrl_done(owner, token, node, seq, status, data)
}

fn context_live(owner: u64, token: u64) -> bool {
    CONTEXTS
        .lock()
        .iter()
        .any(|c| c.owner == owner && c.token == token)
}

static DATAPATH: Datapath = Datapath {
    config_descriptor,
    configure,
    control,
    transfer,
    poll,
    cancel,
    serial_register,
    serial_tx,
    serial_rx,
    wait,
    context_live,
    set_interface,
    video_register,
    video_request,
    video_done,
    video_frame,
    video_header,
    video_log,
    video_stats,
    frame_number,
    video_ctrl_request,
    video_ctrl_data,
    video_ctrl_done,
    take_reset,
    rebind,
    autopm_get,
    autopm_get_now,
    autopm_put,
    needs_remote_wakeup,
};

/// Install the datapath hooks behind the `narf_usb_*` exports. Idempotent;
/// called with the registration host at boot.
pub fn install() {
    let _ = module_usb::register_datapath(&DATAPATH);
}

// ── Test introspection ──────────────────────────────────────────────

#[doc(hidden)]
/// Number of live module USB contexts owned by `owner`.
pub fn __context_count_for_test(owner: u64) -> usize {
    CONTEXTS.lock().iter().filter(|c| c.owner == owner).count()
}

#[doc(hidden)]
/// Mint a context outside the probe path, for smokes that exercise the
/// datapath against a real attached device without loading module text.
pub fn __open_for_test(owner: u64, token: u64, device: Arc<USBDevice>, config: &[u8]) -> bool {
    open(owner, token, device, config)
}

#[doc(hidden)]
/// Retire one test context.
pub fn __retire_for_test(token: u64) {
    retire_token(token);
}

#[doc(hidden)]
/// Number of unconsumed requests in one context.
pub fn __urb_count_for_test(owner: u64, token: u64) -> usize {
    find(&mut CONTEXTS.lock(), owner, token).map_or(0, |c| c.urbs.len())
}

#[cfg(feature = "kernel-test")]
#[path = "module_datapath_tests.rs"]
mod tests;
