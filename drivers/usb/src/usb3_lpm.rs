// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/usb/core/hub.c (GPL-2.0): usb_set_lpm_parameters and what it
//   calls, usb_req_set_sel, usb_set_device_initiated_lpm, usb_set_lpm_timeout,
//   usb_device_may_initiate_lpm, usb_enable_link_state,
//   usb_disable_link_state, usb_enable_lpm, usb_disable_lpm.
// - drivers/usb/core/message.c (GPL-2.0): usb_set_interface,
//   usb_reset_configuration, usb_set_configuration, usb_disable_device.
// - drivers/usb/core/driver.c (GPL-2.0): usb_probe_interface,
//   usb_unbind_interface.
// - drivers/usb/core/sysfs.c (GPL-2.0): usb3_hardware_lpm_attr.
// - drivers/usb/host/xhci.c (GPL-2.0): xhci_calculate_lpm_timeout,
//   xhci_enable_usb3_lpm_timeout, xhci_disable_usb3_lpm_timeout.
//   Original authors: Sarah Sharp; Mathias Nyman
// Linux kernel credits: see LICENSES.md.

//! USB 3 link power management: a link with nothing to transfer goes from U0
//! into U1 or U2, which need less power, and comes back by itself.
//!
//! The port that the device is on begins that after a timeout. The device may
//! begin it as well, once it knows how long the way back to the host takes
//! (SET_SEL). The controller has to know the longest time that it takes to
//! reach the device.
//!
//! Only the controllers with `XHCI_LPM_SUPPORT` in Linux have it
//! ([`LpmHost`]), and of their devices those that say so in their BOS and have
//! no `USB_QUIRK_NO_LPM`. Such a device has the files `usb3_hardware_lpm_u1`
//! and `usb3_hardware_lpm_u2` under `power/`. The `usb3_lpm_permit` of its port
//! may keep a state off.
//!
//! The timeouts follow the endpoints that a device uses, and its drivers. So U1
//! and U2 are off while its configuration or an alternate setting changes
//! ([`Change`], [`pause`]), and are set up again afterwards. A device without a
//! configuration has neither.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::ops::Deref;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::sysfs::{kobject_add_attr, Kobject};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::Deadline;

use crate::attach::{self, HUBS};
use crate::bos::Bos;
use crate::usbdev::{self, Owner, Placement, UsbDev};
use crate::xhci::lpm::{device_initiated, Latency, LowState, LpmHost, Traffic, DISABLED};
use crate::xhci::{ControlLimit, PortSpeed, Xhci, XhciError};
use crate::{control, hub, usb_intf, usb_port, usb_power};

/// `USB_REQ_SET_SEL`.
const REQ_SET_SEL: u8 = 0x30;
/// `USB_DEVICE_U1_ENABLE` and `USB_DEVICE_U2_ENABLE`.
const DEVICE_U1_ENABLE: u16 = 48;
const DEVICE_U2_ENABLE: u16 = 49;
/// `USB_PORT_FEAT_U1_TIMEOUT` and `USB_PORT_FEAT_U2_TIMEOUT`.
const PORT_U1_TIMEOUT: u16 = 23;
const PORT_U2_TIMEOUT: u16 = 24;

/// `USB_TP_TRANSMISSION_DELAY`, there and back.
const TRANSMISSION_NS: u32 = 2 * 40;
/// `USB_PING_RESPONSE_TIME`, and the wait behind a packet of the largest size.
const PING_RESPONSE_NS: u32 = 400 + 2100;

/// How long a request waits for the default endpoint of a hub or a device, and
/// a change of the settings for another one.
const PATIENCE_MS: u64 = 2_000;
const TURN_MS: u64 = 5_000;

/// USB_MAXINTERFACES.
const MAX_INTERFACES: usize = 32;

const STATES: [LowState; 2] = [LowState::U1, LowState::U2];

/// bmRequestType, bRequest, wValue, wIndex.
type Setup = (u8, u8, u16, u16);

#[derive(Debug)]
struct State {
    /// `lpm_disable_count` is zero: the device is configured, and U1 and U2 are
    /// to be on.
    wanted: bool,
    /// `lpm_devinit_allow`: the device knows the latencies.
    knows_latencies: bool,
    /// The timeouts that its port has.
    u1_timeout: u8,
    u2_timeout: u8,
    /// The alternate setting of each interface (`cur_altsetting`), also one
    /// that a driver chose.
    alts: [u8; MAX_INTERFACES],
    /// Somebody changes the settings now ([`Turn`]).
    taken: bool,
}

/// U1 and U2 of a device that can do them (`lpm_capable`).
#[derive(Debug)]
pub(crate) struct Usb3Lpm {
    host: LpmHost,
    /// The root hub is tier 1.
    tier: u32,
    /// `lpm_incapable` of the root port that the device is on.
    barred: bool,
    u1: Latency,
    u2: Latency,
    state: IrqSafeSpinLock<State>,
}

/// The hub that a device is on.
#[derive(Copy, Clone, Debug, Default)]
struct Above {
    /// Its exit latencies, in microseconds.
    exit_us: (u8, u16),
    u1: Latency,
    u2: Latency,
    /// [`hub::HubDescriptor::wakeup_delay_ns`].
    delay_ns: u32,
}

impl Above {
    /// The hub in `slot`.
    fn hub(controller: u8, slot: u8) -> Option<Self> {
        let dev = usbdev::find(controller, slot)?;
        let (_, u1_us, u2_us) = dev.bos.as_ref()?.ss()?;
        let lpm = dev.usb3_lpm.as_ref()?;
        let hubs = HUBS.of(controller).lock();
        let hub = hubs.iter().find(|h| h.hub.slot_id == slot)?;
        Some(Self {
            exit_us: (u1_us, u2_us),
            u1: lpm.u1,
            u2: lpm.u2,
            delay_ns: hub.hub.descriptor.wakeup_delay_ns,
        })
    }
}

/// `usb_set_lpm_mel`, `usb_set_lpm_pel` and `usb_set_lpm_sel` for one state.
/// `hub_us` is the exit latency of the hub, `above` what applies to its own
/// link, and `relay_us` how long it takes to pass a wakeup on. There are `hubs`
/// between the device and the root hub.
fn latency(
    exit_us: u16,
    hub_us: u16,
    above: &Latency,
    delay_ns: u32,
    relay_us: u32,
    hubs: u32,
) -> Latency {
    let link_ns = u32::from(exit_us.max(hub_us)) * 1000;
    let mut mel = above.mel + link_ns + delay_ns + TRANSMISSION_NS;
    if hubs == 0 {
        mel += PING_RESPONSE_NS;
    }
    let pel = link_ns.max(relay_us * 1000 + above.pel);
    let packets_ns = if hubs > 0 {
        2100 + 250 * (hubs - 1) + 250 * hubs
    } else {
        0
    };
    Latency {
        mel,
        pel,
        sel: pel + packets_ns,
        exit_us,
    }
}

impl Usb3Lpm {
    /// `usb_set_lpm_parameters` for a device with these exit latencies that is
    /// `hubs` external hubs away from the root hub.
    fn new(host: LpmHost, (u1_us, u2_us): (u8, u16), above: &Above, hubs: u32) -> Self {
        let (hub_u1, hub_u2) = (u16::from(above.exit_us.0), above.exit_us.1);
        let u2_relay_us = if hub_u2 > hub_u1 {
            1 + hub_u2 - hub_u1
        } else {
            1 + hub_u1
        };
        Self {
            host,
            tier: hubs + 2,
            barred: false,
            u1: latency(u16::from(u1_us), hub_u1, &above.u1, above.delay_ns, 1, hubs),
            u2: latency(
                u2_us,
                hub_u2,
                &above.u2,
                above.delay_ns,
                u32::from(u2_relay_us),
                hubs,
            ),
            state: IrqSafeSpinLock::new(State {
                wanted: false,
                knows_latencies: false,
                u1_timeout: DISABLED,
                u2_timeout: DISABLED,
                alts: [0; MAX_INTERFACES],
                taken: false,
            }),
        }
    }

    fn latency(&self, state: LowState) -> &Latency {
        match state {
            LowState::U1 => &self.u1,
            LowState::U2 => &self.u2,
        }
    }

    fn timeout(&self, state: LowState) -> u8 {
        let now = self.state.lock();
        match state {
            LowState::U1 => now.u1_timeout,
            LowState::U2 => now.u2_timeout,
        }
    }

    fn is_on(&self) -> bool {
        STATES.iter().any(|&state| self.timeout(state) != DISABLED)
    }

    fn wanted(&self) -> bool {
        self.state.lock().wanted
    }

    fn alt(&self, iface: u8) -> u8 {
        let alts = &self.state.lock().alts;
        alts.get(usize::from(iface)).copied().unwrap_or(0)
    }

    /// `calculate_max_exit_latency` with `timeout` for `changed`, in
    /// microseconds. `None` if the controller cannot take it.
    fn max_exit_us(&self, changed: LowState, timeout: u8) -> Option<u16> {
        let us = STATES.iter().map(|&state| {
            let timeout = if state == changed {
                timeout
            } else {
                self.timeout(state)
            };
            if timeout == DISABLED {
                0
            } else {
                self.latency(state).mel.div_ceil(1000)
            }
        });
        u16::try_from(us.max().unwrap_or(0)).ok()
    }

    /// The endpoints that `dev` uses, by interface.
    fn traffic(&self, dev: &UsbDev) -> Vec<(u8, Vec<Traffic>)> {
        let config = dev.active_config().unwrap_or(&[]);
        let of_iface = |iface: usbdev::Interface| {
            let endpoints = usb_intf::alt_endpoints(config, iface.number, self.alt(iface.number));
            let traffic: Vec<Traffic> = endpoints.iter().map(Traffic::of).collect();
            (iface.number, traffic)
        };
        dev.interfaces().into_iter().map(of_iface).collect()
    }

    /// `xhci_calculate_lpm_timeout`: the longest timeout that an endpoint
    /// wants. One that forbids the state forbids it for the device.
    fn wanted_timeout(&self, dev: &UsbDev, state: LowState) -> u8 {
        if self.barred || !self.host.allows_tier(self.tier) {
            return DISABLED;
        }
        let latency = self.latency(state);
        let mut timeout = self.host.endpoint_timeout(state, latency, Traffic::Control);
        if timeout == DISABLED {
            return DISABLED;
        }
        for (iface, endpoints) in self.traffic(dev) {
            let driver = dev.owner(iface);
            if driver.is_some_and(|owner| disables_hub_lpm(dev, &owner)) {
                timeout = device_initiated(state, latency);
                if timeout == DISABLED {
                    return DISABLED;
                }
            }
            for traffic in endpoints {
                let wants = self.host.endpoint_timeout(state, latency, traffic);
                if wants == DISABLED {
                    return DISABLED;
                }
                timeout = timeout.max(wants);
            }
        }
        timeout
    }

    /// `usb_device_may_initiate_lpm`: not if the way back takes longer than
    /// until the next transfer of a periodic endpoint.
    fn device_may_begin(&self, dev: &UsbDev, state: LowState) -> bool {
        let knows_latencies = self.state.lock().knows_latencies;
        let sel_us = u64::from(self.latency(state).sel.div_ceil(1000));
        let mut endpoints = self.traffic(dev).into_iter().flat_map(|(_, all)| all);
        knows_latencies
            && endpoints.all(|traffic| {
                traffic
                    .interval_ns()
                    .is_none_or(|interval| sel_us + 125 <= interval / 1000)
            })
    }

    /// What SET_SEL tells the device (`struct usb_set_sel_req`). `None` if a
    /// value does not fit.
    fn exit_latencies(&self) -> Option<[u8; 6]> {
        let us = |ns: u32| ns.div_ceil(1000);
        let u1_sel = u8::try_from(us(self.u1.sel)).ok()?;
        let u1_pel = u8::try_from(us(self.u1.pel)).ok()?;
        let u2_sel = u16::try_from(us(self.u2.sel)).ok()?.to_le_bytes();
        let u2_pel = u16::try_from(us(self.u2.pel)).ok()?.to_le_bytes();
        Some([u1_sel, u1_pel, u2_sel[0], u2_sel[1], u2_pel[0], u2_pel[1]])
    }
}

/// `disable_hub_initiated_lpm` of the driver `owner` of an interface of `dev`:
/// the port may not begin U1 or U2, only the device.
fn disables_hub_lpm(dev: &UsbDev, owner: &Owner) -> bool {
    match *owner {
        Owner::Driver("cdc_acm" | "cdc_ether" | "btusb") => true,
        Owner::Driver("narf_module") => {
            crate::class_registry::disables_hub_lpm(dev.controller, dev.slot)
        }
        Owner::Driver(_) | Owner::File(_) => false,
    }
}

/// What the settings are written to: a controller, or a model of one.
trait Links: Sync {
    /// A control transfer without a data stage to the host, to the device in
    /// `(slot, generation)`.
    fn request(
        &self,
        to: (u8, u64),
        setup: Setup,
        data: &[u8],
        limit: ControlLimit,
    ) -> impl Future<Output = Result<usize, XhciError>> + Send;

    /// False if the controller has no such USB 3 port.
    fn set_root_timeout(&self, port: u8, state: LowState, timeout: u8) -> bool;

    fn set_max_exit_latency(
        &self,
        slot: u8,
        us: u16,
    ) -> impl Future<Output = Result<(), XhciError>> + Send;
}

impl Links for Xhci {
    async fn request(
        &self,
        (slot, generation): (u8, u64),
        (kind, code, value, index): Setup,
        data: &[u8],
        limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        let patience = Deadline::after_ms(PATIENCE_MS);
        loop {
            let result = self
                .control_out_as_is(slot, generation, kind, code, value, index, data, limit)
                .await;
            let Err(error) = result else {
                return result;
            };
            if !self.try_again(error, &patience).await {
                return result;
            }
        }
    }

    fn set_root_timeout(&self, port: u8, state: LowState, timeout: u8) -> bool {
        self.set_root_port_timeout(port, state, timeout)
    }

    async fn set_max_exit_latency(&self, slot: u8, us: u16) -> Result<(), XhciError> {
        let patience = Deadline::after_ms(PATIENCE_MS);
        loop {
            let result = Xhci::set_max_exit_latency(self, slot, us).await;
            let Err(error) = result else {
                return result;
            };
            if !self.try_again(error, &patience).await {
                return result;
            }
        }
    }
}

/// `usb_set_lpm_timeout`.
async fn set_timeout(
    links: &impl Links,
    dev: &UsbDev,
    lpm: &Usb3Lpm,
    state: LowState,
    timeout: u8,
) -> Result<(), XhciError> {
    match dev.parent_slot {
        None => {
            if !links.set_root_timeout(dev.root_port, state, timeout) {
                return Err(XhciError::BadPort);
            }
        }
        Some(_) => {
            let (slot, port) = dev.hub_port().ok_or(XhciError::BadPort)?;
            let hub = usbdev::find(dev.controller, slot).ok_or(XhciError::BadPort)?;
            let feature = match state {
                LowState::U1 => PORT_U1_TIMEOUT,
                LowState::U2 => PORT_U2_TIMEOUT,
            };
            // `USB_PORT_LPM_TIMEOUT`.
            let index = u16::from(timeout) << 8 | u16::from(port);
            let setup = (
                hub::RT_HOST_TO_DEV_CLASS_OTHER,
                hub::REQ_SET_FEATURE,
                feature,
                index,
            );
            let to = (slot, hub.generation);
            links.request(to, setup, &[], ControlLimit::Stages).await?;
        }
    }
    let mut now = lpm.state.lock();
    match state {
        LowState::U1 => now.u1_timeout = timeout,
        LowState::U2 => now.u2_timeout = timeout,
    }
    Ok(())
}

/// `usb_set_device_initiated_lpm`. Whether the device took it.
async fn let_device_begin(links: &impl Links, dev: &UsbDev, state: LowState, on: bool) -> bool {
    let feature = match state {
        LowState::U1 => DEVICE_U1_ENABLE,
        LowState::U2 => DEVICE_U2_ENABLE,
    };
    let code = if on {
        hub::REQ_SET_FEATURE
    } else {
        hub::REQ_CLEAR_FEATURE
    };
    links
        .request(
            (dev.slot, dev.generation),
            (0x00, code, feature, 0),
            &[],
            ControlLimit::Stages,
        )
        .await
        .is_ok()
}

/// `usb_enable_link_state`. Whether the port lets the link go into `state`.
async fn enable_state(links: &impl Links, dev: &UsbDev, lpm: &Usb3Lpm, state: LowState) -> bool {
    // A device that needs no time at all does not have the state.
    if lpm.latency(state).exit_us == 0 {
        return false;
    }
    let wanted = lpm.wanted_timeout(dev, state);
    let (timeout, exit_us) = match lpm.max_exit_us(state, wanted) {
        Some(us) => (wanted, us),
        None => (DISABLED, 0),
    };
    if links.set_max_exit_latency(dev.slot, exit_us).await.is_err() || timeout == DISABLED {
        return false;
    }
    if set_timeout(links, dev, lpm, state, timeout).await.is_err() {
        let us = lpm.max_exit_us(state, DISABLED).unwrap_or(0);
        // A longer latency than needed does no harm.
        let _ = links.set_max_exit_latency(dev.slot, us).await;
        return false;
    }
    true
}

/// The part of `usb_enable_lpm` once nobody keeps U1 and U2 off any more.
async fn enable(links: &impl Links, dev: &UsbDev, lpm: &Usb3Lpm) {
    if dev.config_value() == 0 {
        return;
    }
    let (u1, u2) = usb_port::lpm_permit(dev);
    for (state, permitted) in [(LowState::U1, u1), (LowState::U2, u2)] {
        if permitted && !enable_state(links, dev, lpm, state).await {
            return;
        }
    }
    for state in STATES {
        if !lpm.device_may_begin(dev, state) || !let_device_begin(links, dev, state, true).await {
            return;
        }
    }
}

/// `usb_disable_lpm`. After an error the port may still let the link go.
async fn disable(links: &impl Links, dev: &UsbDev, lpm: &Usb3Lpm) -> Result<(), XhciError> {
    if dev.config_value() == 0 || !lpm.is_on() {
        return Ok(());
    }
    for state in STATES {
        set_timeout(links, dev, lpm, state, DISABLED).await?;
        let us = lpm.max_exit_us(state, DISABLED).unwrap_or(0);
        // A longer latency than needed does no harm.
        let _ = links.set_max_exit_latency(dev.slot, us).await;
    }
    // The port refuses now whatever the device begins, so an error does no harm.
    if let_device_begin(links, dev, LowState::U1, false).await {
        let_device_begin(links, dev, LowState::U2, false).await;
    }
    Ok(())
}

/// The right to change the settings of a device (`bandwidth_mutex`).
struct Turn<D: Deref<Target = UsbDev>>(D);

impl<D: Deref<Target = UsbDev>> Turn<D> {
    /// `None` for a device without U1 and U2, and if another task does not come
    /// to an end.
    async fn take(dev: D) -> Option<Self> {
        let deadline = Deadline::after_ms(TURN_MS);
        loop {
            let taken = {
                let mut now = dev.usb3_lpm.as_ref()?.state.lock();
                core::mem::replace(&mut now.taken, true)
            };
            if !taken {
                return Some(Self(dev));
            }
            if deadline.expired() {
                return None;
            }
            narf_time::sleep_ms(1).await;
        }
    }
}

impl<D: Deref<Target = UsbDev>> Drop for Turn<D> {
    fn drop(&mut self) {
        if let Some(lpm) = &self.0.usb3_lpm {
            lpm.state.lock().taken = false;
        }
    }
}

/// U1 and U2 of a device that is being registered (`hub_port_init`). Its BOS
/// says whether it is `lpm_capable`.
pub(crate) fn of_new_device(xhci: &Xhci, at: &Placement, bos: Option<&Bos>) -> Option<Usb3Lpm> {
    let bos = bos.filter(|bos| bos.lpm_capable)?;
    if !matches!(at.speed, PortSpeed::Super | PortSpeed::SuperPlus) {
        return None;
    }
    let (_, u1_us, u2_us) = bos.ss()?;
    let above = match at.parent_slot {
        None => Above {
            exit_us: xhci.root_hub_exit_latency_us(),
            ..Above::default()
        },
        Some(slot) => Above::hub(xhci.id(), slot)?,
    };
    let hubs = attach::route_tier(at.route);
    let mut lpm = Usb3Lpm::new(xhci.lpm_host()?, (u1_us, u2_us), &above, hubs);
    lpm.barred = at.parent_slot.is_none() && xhci.root_port_bars_lpm(at.root_port);
    Some(lpm)
}

/// `usb_req_set_sel` for the device in `(slot, generation)`.
async fn send_latencies(links: &impl Links, to: (u8, u64), lpm: &Usb3Lpm) {
    // Without it only the port begins U1 and U2.
    let Some(values) = lpm.exit_latencies() else {
        return;
    };
    let setup = (0x00, REQ_SET_SEL, 0, 0);
    let sent = links
        .request(to, setup, &values, ControlLimit::Stages)
        .await;
    if sent.is_ok_and(|length| length > 0) {
        lpm.state.lock().knows_latencies = true;
    }
}

/// The part of `hub_port_init` for a device that was just addressed.
pub(crate) async fn introduce(xhci: &Xhci, to: (u8, u64), lpm: Option<&Usb3Lpm>) {
    if let Some(lpm) = lpm {
        send_latencies(xhci, to, lpm).await;
    }
}

/// `dev` was reset and has its address again. Its port and the controller's
/// slot forgot the settings.
pub(crate) async fn after_reset(xhci: &Xhci, dev: &UsbDev) {
    let Some(lpm) = &dev.usb3_lpm else {
        return;
    };
    {
        let mut now = lpm.state.lock();
        now.wanted = false;
        now.u1_timeout = DISABLED;
        now.u2_timeout = DISABLED;
        now.alts = [0; MAX_INTERFACES];
    }
    send_latencies(xhci, (dev.slot, dev.generation), lpm).await;
}

/// Set U1 and U2 up anew if they are to be on.
async fn set_up(links: &impl Links, dev: &UsbDev, starts: bool) {
    let Some(lpm) = &dev.usb3_lpm else {
        return;
    };
    let Some(_turn) = Turn::take(dev).await else {
        return;
    };
    let wanted = {
        let mut now = lpm.state.lock();
        now.wanted |= starts;
        now.wanted
    };
    if wanted && disable(links, dev, lpm).await.is_ok() {
        enable(links, dev, lpm).await;
    }
}

/// `dev` has a configuration, and its drivers are bound
/// (`usb_set_configuration`).
pub(crate) async fn configured(xhci: &Xhci, dev: &UsbDev) {
    set_up(xhci, dev, true).await;
}

/// The drivers of `dev` changed (`usb_unbind_interface`), or the
/// `usb3_lpm_permit` of its port.
pub(crate) async fn refresh(xhci: &Xhci, dev: &UsbDev) {
    set_up(xhci, dev, false).await;
}

/// `dev` loses its configuration (`usb_disable_device`), or the system goes down
/// (`usb_unlocked_disable_lpm` of `usb_port_shutdown`).
pub(crate) async fn stop(xhci: &Xhci, dev: &UsbDev) {
    turn_off(xhci, dev).await;
}

/// U1 and U2 go off, and stay off.
async fn turn_off(links: &impl Links, dev: &UsbDev) {
    let Some(lpm) = &dev.usb3_lpm else {
        return;
    };
    let _turn = Turn::take(dev).await;
    lpm.state.lock().wanted = false;
    let _ = disable(links, dev, lpm).await;
}

/// The device in `slot`, if it has U1 and U2.
fn device(xhci: &Xhci, slot: u8, generation: u64) -> Option<Arc<UsbDev>> {
    let dev = usbdev::find(xhci.id(), slot)?;
    (dev.generation == generation && dev.usb3_lpm.is_some()).then_some(dev)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum What {
    Configuration(u8),
    Interface(u8, u8),
}

impl What {
    fn of((kind, code, value, index): Setup) -> Option<Self> {
        match (kind, code) {
            (0x00, control::REQ_SET_CONFIGURATION) => Some(Self::Configuration(value as u8)),
            (0x01, control::REQ_SET_INTERFACE) => Some(Self::Interface(index as u8, value as u8)),
            _ => None,
        }
    }
}

/// A request after which a device uses other endpoints.
pub(crate) struct Change {
    dev: Arc<UsbDev>,
    what: What,
    setup: Setup,
}

impl Change {
    /// `None` if the request `setup` is no such one, or the device in `slot` has
    /// no U1 and U2.
    pub(crate) fn of(xhci: &Xhci, slot: u8, generation: u64, setup: Setup) -> Option<Self> {
        let what = What::of(setup)?;
        let dev = device(xhci, slot, generation)?;
        Some(Self { dev, what, setup })
    }

    /// Send the request, which takes no longer than `limit` lets it.
    pub(crate) async fn request(
        self,
        xhci: &Xhci,
        limit: ControlLimit,
    ) -> Result<usize, XhciError> {
        request_change(xhci, &self.dev, self.what, self.setup, limit).await
    }
}

/// `usb_set_interface` and `usb_reset_configuration`: with U1 and U2 off while
/// the request runs. A new configuration waits for [`configured`].
async fn request_change(
    links: &impl Links,
    dev: &UsbDev,
    what: What,
    setup: Setup,
    limit: ControlLimit,
) -> Result<usize, XhciError> {
    let to = (dev.slot, dev.generation);
    let Some(lpm) = &dev.usb3_lpm else {
        return links.request(to, setup, &[], limit).await;
    };
    let turn = Turn::take(dev).await;
    if turn.is_some() {
        disable(links, dev, lpm).await?;
    }
    let result = links.request(to, setup, &[], limit).await;
    if result.is_ok() {
        let current = dev.config_value();
        let mut now = lpm.state.lock();
        match what {
            What::Configuration(value) => {
                now.alts = [0; MAX_INTERFACES];
                now.wanted &= value == current;
            }
            What::Interface(iface, alt) => {
                if let Some(current) = now.alts.get_mut(usize::from(iface)) {
                    *current = alt;
                }
            }
        }
    }
    if turn.is_some() && lpm.wanted() {
        enable(links, dev, lpm).await;
    }
    result
}

/// U1 and U2 of a device are off until [`Paused::end`].
pub(crate) struct Paused(Turn<Arc<UsbDev>>);

/// Turn U1 and U2 of the device in `slot` off for the time that it gets other
/// endpoints (`usb_hcd_alloc_bandwidth`). `None` if they are off.
pub(crate) async fn pause(
    xhci: &Xhci,
    slot: u8,
    generation: u64,
) -> Result<Option<Paused>, XhciError> {
    let on = |dev: &Arc<UsbDev>| dev.usb3_lpm.as_ref().is_some_and(Usb3Lpm::is_on);
    let Some(dev) = device(xhci, slot, generation).filter(on) else {
        return Ok(None);
    };
    Box::pin(async move {
        let Some(turn) = Turn::take(dev).await else {
            return Ok(None);
        };
        if let Some(lpm) = &turn.0.usb3_lpm {
            disable(xhci, &turn.0, lpm).await?;
        }
        Ok(Some(Paused(turn)))
    })
    .await
}

impl Paused {
    pub(crate) async fn end(self, xhci: &Xhci) {
        let dev = &self.0 .0;
        if let Some(lpm) = dev.usb3_lpm.as_ref().filter(|lpm| lpm.wanted()) {
            Box::pin(enable(xhci, dev, lpm)).await;
        }
    }
}

/// Carry out what was written to `usb3_lpm_permit`.
pub(crate) async fn run_pending(xhci: &Xhci) {
    for dev in usb_port::take_lpm_changes(xhci.id()) {
        usb_power::autoresume(&dev).await;
        refresh(xhci, &dev).await;
    }
}

/// `usb3_hardware_lpm_attr_group`, in the directory `power` of `dev`.
pub(crate) fn publish_device(power: &TcbArc<Kobject>, dev: &Arc<UsbDev>) {
    if dev.usb3_lpm.is_none() {
        return;
    }
    let files = [
        ("usb3_hardware_lpm_u1", LowState::U1),
        ("usb3_hardware_lpm_u2", LowState::U2),
    ];
    for (name, state) in files {
        let dev = dev.clone();
        kobject_add_attr(power, name, move || {
            let lpm = dev.usb3_lpm.as_ref();
            let on = lpm.is_some_and(|lpm| lpm.timeout(state) != DISABLED);
            String::from(if on { "enabled\n" } else { "disabled\n" })
        });
    }
}

#[cfg(feature = "kernel-test")]
#[path = "usb3_lpm_tests.rs"]
mod tests;
