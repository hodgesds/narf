// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The USB device registry: Linux's `struct usb_device` bookkeeping for
//! every addressed device.
//!
//! The registry holds what usbfs, sysfs and the raw-HID binding need
//! that the per-class bindings never kept:
//!
//! - bus and device numbers;
//! - the port path;
//! - the raw device and configuration descriptors and the strings;
//! - the active configuration;
//! - which interfaces are claimed, and by whom.
//!
//! **Bus numbers** follow Linux's HCD registration order. Each xHCI
//! registers its USB 2 root hub, then its USB 3 root hub when it has
//! USB 3 ports (`xhci_pci_probe` → `usb_add_hcd` twice). Controllers are
//! taken in probe order, so the four xHCIs of a Phoenix laptop are buses
//! 1–8. Each EHCI, OHCI and UHCI controller is one bus after those that
//! are there at boot, in probe order. A bus keeps its number.
//!
//! **Root-hub ports** are numbered per root hub: an xHCI port's number
//! is its position among the controller's ports of the same major
//! protocol (`xhci_setup_port_arrays`).
//!
//! **Device numbers** come from `choose_devnum`: each bus hands out
//! 1..=127 round-robin from `devnum_next`, and the root hub holds 1.
//!
//! **The device path** (`devpath`) is the root-hub port followed by
//! each hub port from the route string (`2.3`). The device's sysfs and
//! usbfs name is `busnum-devpath` (`1-2.3`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::{shared_arc, IrqSafeSpinLock, SharedRegistryLock};

use crate::usb_quirks::flags as quirks;
use crate::xhci::{route_port, PortSpeed, Route, Xhci};

/// Who holds an interface: a kernel class driver, or a usbfs open file
/// (Linux `usb_driver_claim_interface` with usbfs's driver).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    Driver(&'static str),
    File(u64),
}

/// One interface of the active configuration (alternate setting 0).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub num_endpoints: u8,
}

#[derive(Debug)]
struct DevState {
    /// `bConfigurationValue` of the active configuration; 0 when
    /// unconfigured.
    config: u8,
    claims: Vec<(u8, Owner)>,
    /// `(bInterfaceNumber, bAlternateSetting)` for interfaces whose
    /// current setting is not 0 (`intf->cur_altsetting`).
    alts: Vec<(u8, u8)>,
}

/// The link of a device: `udev->speed`, and its Rx and Tx lanes
/// (`udev->rx_lanes`, `tx_lanes`). A reset may make a SuperSpeed one faster.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub speed: PortSpeed,
    pub lanes: (u8, u8),
}

/// One addressed USB device.
#[derive(Debug)]
pub struct UsbDev {
    pub controller: u8,
    pub slot: u8,
    pub generation: u64,
    pub busnum: u8,
    pub devnum: u8,
    /// xHCI root port the device's branch hangs off.
    pub root_port: u8,
    /// The hub ports below the root port.
    pub route: Route,
    /// Linux `devpath`: root-hub port, then hub ports (`2.3`).
    pub devpath: String,
    link: IrqSafeSpinLock<Link>,
    /// Slot of the parent hub, `None` on a root port.
    pub parent_slot: Option<u8>,
    /// The 18-byte device descriptor.
    pub descriptor: [u8; 18],
    /// Every configuration descriptor, full length, in index order.
    pub configs: Vec<Vec<u8>>,
    /// `configs` as `usb_parse_configuration` keeps them, if that leaves out
    /// an endpoint ([`crate::usb_quirks::without_ignored_endpoints`]).
    parsed: Option<Vec<Vec<u8>>>,
    /// The BOS descriptor set (`udev->bos`), read when bcdUSB is 0x0201
    /// or later.
    pub bos: Option<crate::bos::Bos>,
    /// Link power management in L1, if the device and its port can do it.
    pub(crate) usb2_lpm: Option<crate::usb2_lpm::Usb2Lpm>,
    /// Link power management in U1 and U2, if the device and its controller can
    /// do it.
    pub(crate) usb3_lpm: Option<crate::usb3_lpm::Usb3Lpm>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    /// The configuration and interface strings (`iConfiguration`,
    /// `iInterface` of every alternate setting) by string index, read at
    /// enumeration unless `USB_QUIRK_CONFIG_INTF_STRINGS` (Linux caches
    /// them in `usb_set_configuration` / `usb_create_sysfs_intf_files`).
    pub strings: Vec<(u8, String)>,
    state: SharedRegistryLock<DevState>,
}

impl UsbDev {
    /// `dev_name(&udev->dev)`: `busnum-devpath`.
    pub fn name(&self) -> String {
        format!("{}-{}", self.busnum, self.devpath)
    }

    pub fn link(&self) -> Link {
        *self.link.lock()
    }

    /// The link that the device has after a reset.
    pub(crate) fn set_link(&self, link: Link) {
        *self.link.lock() = link;
    }

    pub fn speed(&self) -> PortSpeed {
        self.link().speed
    }

    pub fn vendor(&self) -> u16 {
        u16::from_le_bytes([self.descriptor[8], self.descriptor[9]])
    }

    pub fn product_id(&self) -> u16 {
        u16::from_le_bytes([self.descriptor[10], self.descriptor[11]])
    }

    pub fn bcd_device(&self) -> u16 {
        u16::from_le_bytes([self.descriptor[12], self.descriptor[13]])
    }

    pub fn bcd_usb(&self) -> u16 {
        u16::from_le_bytes([self.descriptor[2], self.descriptor[3]])
    }

    /// `bDeviceClass` / `bDeviceSubClass` / `bDeviceProtocol`.
    pub fn class_triple(&self) -> (u8, u8, u8) {
        (self.descriptor[4], self.descriptor[5], self.descriptor[6])
    }

    /// `(parent hub slot, port on that hub)` for a device behind a hub:
    /// the route string's deepest tier is the device's own port.
    pub fn hub_port(&self) -> Option<(u8, u8)> {
        let parent = self.parent_slot?;
        let port = (0..5)
            .map(|tier| route_port(self.route, tier))
            .take_while(|port| *port != 0)
            .last()
            .unwrap_or(0);
        (port != 0).then_some((parent, port))
    }

    /// Active `bConfigurationValue` (0 when unconfigured).
    pub fn config_value(&self) -> u8 {
        self.state.lock().config
    }

    /// Record that `SET_CONFIGURATION(value)` succeeded. Claims belong
    /// to the old configuration's interfaces and are dropped.
    pub fn set_config_value(&self, value: u8) {
        let (changed, reset) = {
            let mut st = self.state.lock();
            let changed = st.config != value;
            if changed {
                st.claims.clear();
            }
            // SET_CONFIGURATION puts every interface at setting 0, even
            // when the value is unchanged (`usb_reset_configuration`).
            let reset: Vec<u8> = st.alts.drain(..).map(|(i, _)| i).collect();
            st.config = value;
            (changed, reset)
        };
        if changed {
            // usb_set_configuration: the old configuration's interfaces go
            // (`usb_disable_device`), and the new one's start with the
            // bus's `interface_authorized_default`.
            crate::usb_intf::unpublish_interfaces(self);
            crate::usb_authorization::interfaces_created(self);
        } else {
            for iface in reset {
                crate::usb_intf::alt_changed(self, iface);
            }
        }
    }

    /// The string descriptor `index` read at enumeration.
    pub fn string(&self, index: u8) -> Option<&str> {
        self.strings
            .iter()
            .find(|(i, _)| *i == index && index != 0)
            .map(|(_, s)| s.as_str())
    }

    /// Current alternate setting of `iface` (0 until SET_INTERFACE).
    pub fn alt_setting(&self, iface: u8) -> u8 {
        self.state
            .lock()
            .alts
            .iter()
            .find(|(i, _)| *i == iface)
            .map_or(0, |(_, alt)| *alt)
    }

    /// Record that `SET_INTERFACE(iface, alt)` succeeded.
    pub fn set_alt_setting(&self, iface: u8, alt: u8) {
        {
            let mut st = self.state.lock();
            st.alts.retain(|(i, _)| *i != iface);
            if alt != 0 {
                st.alts.push((iface, alt));
            }
        }
        // usb_set_interface: the endpoint devices and the `interface`
        // string follow the new setting.
        crate::usb_intf::alt_changed(self, iface);
    }

    /// Whether this record is still the registered device (Linux
    /// `dev->state != USB_STATE_NOTATTACHED`).
    pub fn attached(self: &Arc<Self>) -> bool {
        find(self.controller, self.slot).is_some_and(|d| Arc::ptr_eq(&d, self))
    }

    /// Every configuration descriptor (`udev->config`), without the endpoints
    /// that a quirk says to ignore.
    pub fn parsed_configs(&self) -> &[Vec<u8>] {
        self.parsed.as_deref().unwrap_or(&self.configs)
    }

    /// The active configuration's descriptor blob, from
    /// [`Self::parsed_configs`].
    pub fn active_config(&self) -> Option<&[u8]> {
        let value = self.config_value();
        self.parsed_configs()
            .iter()
            .find(|c| c.len() >= 9 && c[5] == value)
            .map(|c| c.as_slice())
    }

    /// The active configuration's interfaces (alternate setting 0).
    pub fn interfaces(&self) -> Vec<Interface> {
        let honor = crate::usb_quirks::of_dev(self) & quirks::HONOR_BNUMINTERFACES != 0;
        self.active_config()
            .map(|c| parse_interfaces(c, honor))
            .unwrap_or_default()
    }

    /// Claim `iface` for `owner` (`usb_driver_claim_interface`).
    /// `Err` carries the current holder when someone else has it.
    pub fn claim(&self, iface: u8, owner: Owner) -> Result<(), Owner> {
        {
            let mut st = self.state.lock();
            if let Some((_, held)) = st.claims.iter().find(|(i, _)| *i == iface) {
                return if *held == owner {
                    Ok(())
                } else {
                    Err(held.clone())
                };
            }
            st.claims.push((iface, owner));
        }
        crate::usb_intf::claims_changed(self);
        Ok(())
    }

    /// Release `iface` if `owner` holds it. Returns whether it did.
    pub fn release(&self, iface: u8, owner: &Owner) -> bool {
        let released = {
            let mut st = self.state.lock();
            let before = st.claims.len();
            st.claims.retain(|(i, o)| !(*i == iface && o == owner));
            st.claims.len() != before
        };
        if released {
            crate::usb_intf::claims_changed(self);
        }
        released
    }

    /// Release everything `owner` holds.
    pub fn release_all(&self, owner: &Owner) {
        self.state.lock().claims.retain(|(_, o)| o != owner);
        crate::usb_intf::claims_changed(self);
    }

    /// Release every interface a kernel driver holds (the class bindings
    /// were torn down), keeping usbfs claims. Returns the interfaces
    /// released.
    pub fn release_drivers(&self, keep: impl Fn(u8, &Owner) -> bool) -> Vec<u8> {
        let released: Vec<u8> = {
            let mut st = self.state.lock();
            let (gone, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut st.claims)
                .into_iter()
                .partition(|(i, o)| matches!(o, Owner::Driver(_)) && !keep(*i, o));
            st.claims = kept;
            gone.into_iter().map(|(i, _)| i).collect()
        };
        if !released.is_empty() {
            crate::usb_intf::claims_changed(self);
        }
        released
    }

    /// Every `(interface, owner)` claim.
    pub fn claims(&self) -> Vec<(u8, Owner)> {
        self.state.lock().claims.clone()
    }

    /// Who holds `iface`, if anyone.
    pub fn owner(&self, iface: u8) -> Option<Owner> {
        self.state
            .lock()
            .claims
            .iter()
            .find(|(i, _)| *i == iface)
            .map(|(_, o)| o.clone())
    }
}

/// Walk a configuration descriptor for its interfaces at alternate
/// setting 0 (USB 2.0 §9.6.5: `bLength`, type 4, number at +2, alt at
/// +3, endpoints at +4, class triple at +5..+7).
pub fn interfaces_of(config: &[u8]) -> Vec<Interface> {
    parse_interfaces(config, false)
}

/// [`interfaces_of`], and with `honor_bnuminterfaces`
/// (`USB_QUIRK_HONOR_BNUMINTERFACES`, `usb_parse_configuration`) every
/// interface descriptor after the first `bNumInterfaces` distinct
/// interfaces is ignored.
pub fn parse_interfaces(config: &[u8], honor_bnuminterfaces: bool) -> Vec<Interface> {
    let declared = usize::from(config.get(4).copied().unwrap_or(0));
    let mut seen: Vec<u8> = Vec::new();
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 2 <= config.len() {
        let len = usize::from(config[at]);
        if len < 2 || at + len > config.len() {
            break;
        }
        if config[at + 1] == 0x04 && len >= 9 {
            let number = config[at + 2];
            if honor_bnuminterfaces && seen.len() >= declared {
                at += len;
                continue;
            }
            if !seen.contains(&number) {
                seen.push(number);
            }
            if config[at + 3] == 0 {
                out.push(Interface {
                    number,
                    num_endpoints: config[at + 4],
                    class: config[at + 5],
                    subclass: config[at + 6],
                    protocol: config[at + 7],
                });
            }
        }
        at += len;
    }
    out
}

// ── Bus and port numbering ───────────────────────────────────────────

/// One root hub: the bus Linux gives it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RootHub {
    pub controller: u8,
    pub busnum: u8,
    /// USB 3 (SuperSpeed) root hub, as opposed to USB 2.
    pub usb3: bool,
    /// Ports on this root hub.
    pub ports: u8,
}

/// Root-hub major protocol for an xHCI port: 3 for SuperSpeed ports,
/// 2 otherwise (USB 2 and 1.1 ports share the USB 2 root hub).
fn usb3_port(xhci: &Xhci, port: u8) -> bool {
    xhci.port_protocol(port) == 3
}

/// `busmap` (`usb_register_bus`): bus N is entry N - 1, its controller and
/// whether it is the USB 3 one. A bus keeps its number.
static BUS_NUMBERS: SharedRegistryLock<Vec<(u8, bool)>> = SharedRegistryLock::new(Vec::new());

/// The number of a controller's bus, given when it is first asked for.
pub(crate) fn bus_number(controller: u8, usb3: bool) -> u8 {
    let mut buses = BUS_NUMBERS.lock();
    let known = buses.iter().position(|b| *b == (controller, usb3));
    let at = known.unwrap_or_else(|| {
        buses.push((controller, usb3));
        buses.len() - 1
    });
    at as u8 + 1
}

#[doc(hidden)]
pub fn __bus_number_for_test(controller: u8, usb3: bool) -> u8 {
    bus_number(controller, usb3)
}

/// Every root hub, numbered as Linux numbers its buses.
pub fn root_hubs() -> Vec<RootHub> {
    let mut controllers = crate::xhci::controllers();
    controllers.sort_by_key(|c| c.id());
    let mut out = Vec::new();
    for c in &controllers {
        let usb3_ports = (1..=c.max_ports()).filter(|&p| usb3_port(c, p)).count() as u8;
        let usb2_ports = c.max_ports() - usb3_ports;
        out.push(RootHub {
            controller: c.id(),
            busnum: bus_number(c.id(), false),
            usb3: false,
            ports: usb2_ports,
        });
        if usb3_ports != 0 {
            out.push(RootHub {
                controller: c.id(),
                busnum: bus_number(c.id(), true),
                usb3: true,
                ports: usb3_ports,
            });
        }
    }
    for c in crate::legacy::controllers() {
        out.push(RootHub {
            controller: c.id(),
            busnum: bus_number(c.id(), false),
            usb3: false,
            ports: c.max_ports(),
        });
    }
    out
}

/// The bus of EHCI, OHCI or UHCI controller `controller`: the published
/// root hub's, which stays when a controller probes later.
pub(crate) fn legacy_busnum(controller: u8) -> Option<u8> {
    crate::usb_intf::root_hubs_of(controller)
        .first()
        .map(|r| r.busnum)
        .or_else(|| {
            root_hubs()
                .into_iter()
                .find(|h| h.controller == controller)
                .map(|h| h.busnum)
        })
}

/// The bus a device on `root_port` of `xhci` belongs to.
pub fn busnum_for(xhci: &Xhci, root_port: u8) -> Option<u8> {
    let usb3 = usb3_port(xhci, root_port);
    root_hubs()
        .into_iter()
        .find(|h| h.controller == xhci.id() && h.usb3 == usb3)
        .map(|h| h.busnum)
}

/// The root-hub-relative number of xHCI port `port`.
pub fn rh_port(xhci: &Xhci, port: u8) -> u8 {
    let usb3 = usb3_port(xhci, port);
    1 + (1..port).filter(|&p| usb3_port(xhci, p) == usb3).count() as u8
}

/// `devpath` for a device on root-hub port `rh_port` with xHCI route
/// string `route`: the root-hub port, then one `.port` per tier.
pub fn devpath(rh_port: u8, route: Route) -> String {
    let mut s = format!("{rh_port}");
    for tier in 0..5 {
        match route_port(route, tier) {
            0 => break,
            port => s.push_str(&format!(".{port}")),
        }
    }
    s
}

/// A root hub's descriptors as Linux synthesizes them (`hcd.c`): the
/// USB 2 or USB 3 root-hub device descriptor and its one configuration,
/// one hub interface with a 4-byte status-change endpoint (plus the SS
/// companion on USB 3). As `rh_call_control` patches them for xHCI, the
/// USB 2 descriptor reports an integrated single TT (protocol 1 in
/// `bDeviceProtocol`) and the configuration remote wakeup
/// (`bmAttributes` 0xe0).
/// `bcdDevice` is the kernel version. An EHCI root hub has no translator,
/// and OHCI and UHCI have a USB 1.1 root hub (`usb11_rh_dev_descriptor`,
/// `fs_rh_config_descriptor`).
pub fn root_hub_descriptors(hub: &RootHub) -> Vec<u8> {
    root_hub_descriptors_for(hub, crate::usb_sysfs::hcd_of(hub.controller))
}

pub(crate) fn root_hub_descriptors_for(hub: &RootHub, hcd: crate::usb_sysfs::Hcd) -> Vec<u8> {
    let [bcd_lo, bcd_hi] = crate::usb_sysfs::ROOT_HUB_BCD_DEVICE.to_le_bytes();
    let mut d = if hub.usb3 {
        alloc::vec![
            0x12, 0x01, 0x00, 0x03, 0x09, 0x00, 0x03, 0x09, 0x6b, 0x1d, 0x03, 0x00, bcd_lo, bcd_hi,
            0x03, 0x02, 0x01, 0x01,
        ]
    } else {
        alloc::vec![
            0x12, 0x01, 0x00, 0x02, 0x09, 0x00, 0x01, 0x40, 0x6b, 0x1d, 0x02, 0x00, bcd_lo, bcd_hi,
            0x03, 0x02, 0x01, 0x01,
        ]
    };
    // wMaxPacketSize = (USB_MAXCHILDREN + 1 + 7) / 8 = 4.
    let hub_if: [u8; 25] = [
        0x09, 0x02, 0x19, 0x00, 0x01, 0x01, 0x00, 0xe0, 0x00, // configuration
        0x09, 0x04, 0x00, 0x00, 0x01, 0x09, 0x00, 0x00, 0x00, // hub interface
        0x07, 0x05, 0x81, 0x03, 0x04, 0x00, 0x0c, // status-change endpoint
    ];
    d.extend_from_slice(&hub_if);
    if hub.usb3 {
        d.extend_from_slice(&[0x06, 0x30, 0x00, 0x00, 0x02, 0x00]);
        // wTotalLength 0x1f with the companion.
        d[18 + 2] = 0x1f;
    } else {
        d[6] = u8::from(hcd.has_tt);
        if hcd.usb11 {
            // bcdUSB 1.10, idProduct 1.
            d[2..4].copy_from_slice(&0x0110u16.to_le_bytes());
            d[10..12].copy_from_slice(&1u16.to_le_bytes());
            // wMaxPacketSize 2, bInterval 255.
            d[18 + 22] = 2;
            d[18 + 24] = 0xff;
        }
    }
    d
}

/// Every distinct non-zero `iConfiguration` (+6 of a configuration
/// descriptor) and `iInterface` (+8 of every interface descriptor, all
/// alternate settings) in `configs`.
pub fn string_indexes(configs: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut add = |i: u8| {
        if i != 0 && !out.contains(&i) {
            out.push(i);
        }
    };
    for c in configs {
        if let Some(&i) = c.get(6) {
            add(i);
        }
        let mut at = 0usize;
        while at + 2 <= c.len() {
            let len = usize::from(c[at]);
            if len < 2 || at + len > c.len() {
                break;
            }
            if c[at + 1] == 0x04 && len >= 9 {
                add(c[at + 8]);
            }
            at += len;
        }
    }
    out
}

/// The root hub's own `struct usb_device` as NARF publishes it, built
/// from the descriptors [`root_hub_descriptors`] synthesizes and still
/// unconfigured: [`crate::usb_intf`] configures it and binds `hub` to its
/// interface (`register_root_hub` → `usb_new_device` → `hub_probe`). Not
/// in the registry: usbfs and the supervisor know root hubs as
/// [`RootHub`]; this record backs their interface, endpoint and port
/// devices in sysfs. Keyed like the root hub's quirks: slot 0,
/// generation = bus number.
pub fn root_hub_record(hub: &RootHub) -> UsbDev {
    let blob = root_hub_descriptors(hub);
    let mut descriptor = [0u8; 18];
    descriptor.copy_from_slice(&blob[..18]);
    UsbDev {
        controller: hub.controller,
        slot: 0,
        generation: u64::from(hub.busnum),
        busnum: hub.busnum,
        devnum: 1,
        root_port: 0,
        route: 0,
        devpath: String::from("0"),
        link: IrqSafeSpinLock::new(Link {
            speed: crate::usb_sysfs::hcd_of(hub.controller).root_hub_speed(hub.usb3),
            lanes: (1, 1),
        }),
        parent_slot: None,
        descriptor,
        configs: alloc::vec![blob[18..].to_vec()],
        parsed: None,
        bos: None,
        usb2_lpm: None,
        usb3_lpm: None,
        manufacturer: None,
        product: None,
        serial: None,
        strings: Vec::new(),
        state: SharedRegistryLock::new(DevState {
            config: 0,
            claims: Vec::new(),
            alts: Vec::new(),
        }),
    }
}

// ── Device numbers ───────────────────────────────────────────────────

#[derive(Debug)]
struct BusMap {
    busnum: u8,
    /// Bit n set when devnum n is taken; bit 1 is the root hub.
    map: u128,
    next: u8,
}

static DEVMAPS: SharedRegistryLock<Vec<BusMap>> = SharedRegistryLock::new(Vec::new());

/// `choose_devnum`: the first free number at or after `devnum_next`,
/// wrapping to 1; `devnum_next` moves past it (back to 1 after 127).
pub fn alloc_devnum(busnum: u8) -> Option<u8> {
    let mut g = DEVMAPS.lock();
    let idx = match g.iter().position(|b| b.busnum == busnum) {
        Some(i) => i,
        None => {
            // usb_add_hcd: the root hub is devnum 1, devnum_next 2.
            g.push(BusMap {
                busnum,
                map: 1 << 1,
                next: 2,
            });
            g.len() - 1
        }
    };
    let b = &mut g[idx];
    let free = |from: u8, b: &BusMap| (from..128).find(|&n| b.map & (1u128 << n) == 0);
    let devnum = free(b.next, b).or_else(|| free(1, b))?;
    b.next = if devnum >= 127 { 1 } else { devnum + 1 };
    b.map |= 1u128 << devnum;
    Some(devnum)
}

/// Return `devnum` to `busnum`'s pool (`release_devnum`).
pub fn free_devnum(busnum: u8, devnum: u8) {
    if devnum == 1 || devnum >= 128 {
        return;
    }
    if let Some(b) = DEVMAPS.lock().iter_mut().find(|b| b.busnum == busnum) {
        b.map &= !(1u128 << devnum);
    }
}

// ── Registry ─────────────────────────────────────────────────────────

static DEVICES: SharedRegistryLock<Vec<Arc<UsbDev>>> = SharedRegistryLock::new(Vec::new());

/// Fetch configuration descriptor `index` in full, with the device's
/// quirks (`usb_get_configuration`): `WINDOWS_CONFIG_REQ_SIZE` asks for
/// 255 bytes first, which may already hold the whole descriptor, and
/// `DELAY_INIT` waits 200 ms before the full read.
pub async fn fetch_config(xhci: &Xhci, slot: u8, index: u8) -> Option<Vec<u8>> {
    let q = crate::usb_quirks::of_live(xhci, slot);
    let mut head = alloc::vec![0u8; if q & quirks::WINDOWS_CONFIG_REQ_SIZE != 0 { 255 } else { 9 }];
    let got = xhci
        .get_config_descriptor(slot, index, &mut head)
        .await
        .ok()?;
    if got < 4 {
        return None;
    }
    let total = usize::from(u16::from_le_bytes([head[2], head[3]]));
    if !(9..=0xffff).contains(&total) {
        return None;
    }
    if q & quirks::DELAY_INIT != 0 {
        narf_time::sleep_ms(200).await;
    }
    if got >= total {
        head.truncate(total);
        return Some(head);
    }
    let mut full = alloc::vec![0u8; total];
    let n = xhci
        .get_config_descriptor(slot, index, &mut full)
        .await
        .ok()?;
    full.truncate(n);
    Some(full)
}

/// [`UsbDev::parsed`] for a device with `quirks`.
fn parse_configs(descriptor: &[u8; 18], quirks: u32, configs: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let vid = u16::from_le_bytes([descriptor[8], descriptor[9]]);
    let pid = u16::from_le_bytes([descriptor[10], descriptor[11]]);
    let parse = |c: &Vec<u8>| crate::usb_quirks::without_ignored_endpoints(vid, pid, quirks, c);
    let parsed: Vec<Option<Vec<u8>>> = configs.iter().map(parse).collect();
    parsed.iter().any(Option::is_some).then(|| {
        let all = parsed.into_iter().zip(configs);
        all.map(|(p, c)| p.unwrap_or_else(|| c.clone())).collect()
    })
}

/// What [`register`] needs to know about where the device sits.
#[derive(Copy, Clone, Debug)]
pub struct Placement {
    pub root_port: u8,
    pub route: Route,
    pub speed: PortSpeed,
    pub parent_slot: Option<u8>,
    /// (Rx, Tx) lanes of the device's link (`udev->rx_lanes` /
    /// `tx_lanes`, hub.c `hub_port_wait_reset`).
    pub lanes: (u8, u8),
}

/// Record a newly addressed device (`usb_new_device`'s bookkeeping):
/// number it, read every configuration descriptor and its strings.
/// The device starts unconfigured. Returns `None` when the bus has no
/// free device number.
pub async fn register(
    xhci: &Xhci,
    slot: u8,
    descriptor: [u8; 18],
    at: Placement,
) -> Option<Arc<UsbDev>> {
    remove(xhci.id(), slot);
    let busnum = busnum_for(xhci, at.root_port)?;
    let devnum = alloc_devnum(busnum)?;
    let generation = xhci.device_generation(slot).unwrap_or(0);
    let key = (xhci.id(), slot, generation);
    let mut descriptor = descriptor;
    // usb_detect_quirks, right after the device descriptor (hub_port_init);
    // the reads below see them.
    let amd = crate::usb_quirks::amd_resume_quirk(at.parent_slot.is_none(), at.speed);
    let mut q = crate::usb_quirks::detect(&descriptor, amd);
    crate::usb_quirks::set(key, q);
    // hub_port_init: a USB 2.01+ device's BOS, kept with the LPM answer.
    let bcd_usb = u16::from_le_bytes([descriptor[2], descriptor[3]]);
    let mut bos = None;
    if bcd_usb >= 0x0201 {
        bos = crate::bos::fetch(xhci, slot, q).await;
        if let Some(b) = bos.as_mut() {
            let parent_lpm = match at.parent_slot {
                None => xhci.root_hub_exit_latency_us() != (0, 0),
                Some(p) => find(xhci.id(), p)
                    .and_then(|h| h.bos.as_ref().map(|b| b.lpm_capable))
                    .unwrap_or(false),
            };
            b.lpm_capable = crate::bos::supports_lpm(at.speed, q, Some(b), parent_lpm);
        }
    }
    let usb2_lpm = crate::usb2_lpm::of_new_device(
        xhci,
        at.parent_slot.is_none(),
        at.root_port,
        at.speed,
        descriptor[4],
        bos.as_ref(),
    );
    let usb3_lpm = crate::usb3_lpm::of_new_device(xhci, &at, bos.as_ref());
    crate::usb3_lpm::introduce(xhci, (slot, generation), usb3_lpm.as_ref()).await;
    // hub_port_connect: a DELAY_INIT device gets 2 s before usb_new_device.
    if q & quirks::DELAY_INIT != 0 {
        narf_time::sleep_ms(2000).await;
    }
    // usb_get_configuration: FORCE_ONE_CONFIG reads one configuration of
    // a device that claims none, and the descriptor says so from then on.
    if descriptor[17] == 0 && q & quirks::FORCE_ONE_CONFIG != 0 {
        descriptor[17] = 1;
    }
    let mut configs = Vec::new();
    for index in 0..descriptor[17] {
        match fetch_config(xhci, slot, index).await {
            Some(c) => configs.push(c),
            None => break,
        }
    }
    let string = |index: u8| crate::hid::identity::fetch_product_string(xhci, slot, index);
    let manufacturer = string(descriptor[14]).await;
    let product = string(descriptor[15]).await;
    let serial = string(descriptor[16]).await;
    let mut strings = Vec::new();
    if q & quirks::CONFIG_INTF_STRINGS == 0 {
        for index in string_indexes(&configs) {
            if let Some(s) = string(index).await {
                strings.push((index, s));
            }
        }
    }
    // usb_enumerate_device: usb_detect_interface_quirks once the
    // configurations are read.
    let vid = u16::from_le_bytes([descriptor[8], descriptor[9]]);
    q |= crate::usb_quirks::interface_quirks(vid, &configs, q & quirks::HONOR_BNUMINTERFACES != 0);
    crate::usb_quirks::set(key, q);
    let dev = shared_arc(UsbDev {
        controller: xhci.id(),
        slot,
        generation,
        busnum,
        devnum,
        root_port: at.root_port,
        route: at.route,
        devpath: devpath(rh_port(xhci, at.root_port), at.route),
        link: IrqSafeSpinLock::new(Link {
            speed: at.speed,
            lanes: at.lanes,
        }),
        parent_slot: at.parent_slot,
        descriptor,
        parsed: parse_configs(&descriptor, q, &configs),
        configs,
        bos,
        usb2_lpm,
        usb3_lpm,
        manufacturer,
        product,
        serial,
        strings,
        state: SharedRegistryLock::new(DevState {
            config: 0,
            claims: Vec::new(),
            alts: Vec::new(),
        }),
    });
    // Without it the device works as well.
    let _ = crate::usb2_lpm::enable(xhci, &dev).await;
    // The decision is final before anyone can see the device.
    crate::usb_authorization::confirm(&dev);
    DEVICES.lock().push(dev.clone());
    crate::usb_sysfs::publish_device(xhci.bus_addr(), &dev);
    Some(dev)
}

/// [`register`] for `usb`, a device on an EHCI, OHCI or UHCI controller at
/// `addr`. Its supervisor has read the configuration descriptors.
pub(crate) async fn register_legacy(
    usb: &crate::device::USBDevice,
    addr: narf_bus::BusAddr,
    descriptor: [u8; 18],
    configs: Vec<Vec<u8>>,
    at: Placement,
) -> Option<Arc<UsbDev>> {
    let (controller, slot, generation) = (usb.controller_id(), usb.slot_id(), usb.generation());
    remove(controller, slot);
    let busnum = legacy_busnum(controller)?;
    let devnum = alloc_devnum(busnum)?;
    let amd = crate::usb_quirks::amd_resume_quirk(at.parent_slot.is_none(), at.speed);
    let mut q = crate::usb_quirks::detect(&descriptor, amd);
    let vid = u16::from_le_bytes([descriptor[8], descriptor[9]]);
    q |= crate::usb_quirks::interface_quirks(vid, &configs, q & quirks::HONOR_BNUMINTERFACES != 0);
    crate::usb_quirks::set((controller, slot, generation), q);
    let mut bos = None;
    if u16::from_le_bytes([descriptor[2], descriptor[3]]) >= 0x0201 {
        bos = crate::bos::fetch_legacy(usb, q).await;
        if let Some(b) = bos.as_mut() {
            b.lpm_capable = crate::bos::supports_lpm(at.speed, q, Some(b), false);
        }
    }
    let string = |index: u8| crate::hid::identity::device_string(usb, index);
    let manufacturer = string(descriptor[14]).await;
    let product = string(descriptor[15]).await;
    let serial = string(descriptor[16]).await;
    let mut strings = Vec::new();
    if q & quirks::CONFIG_INTF_STRINGS == 0 {
        for index in string_indexes(&configs) {
            if let Some(s) = string(index).await {
                strings.push((index, s));
            }
        }
    }
    let dev = shared_arc(UsbDev {
        controller,
        slot,
        generation,
        busnum,
        devnum,
        root_port: at.root_port,
        route: at.route,
        devpath: devpath(at.root_port, at.route),
        link: IrqSafeSpinLock::new(Link {
            speed: at.speed,
            lanes: at.lanes,
        }),
        parent_slot: at.parent_slot,
        descriptor,
        parsed: parse_configs(&descriptor, q, &configs),
        configs,
        bos,
        usb2_lpm: None,
        usb3_lpm: None,
        manufacturer,
        product,
        serial,
        strings,
        state: SharedRegistryLock::new(DevState {
            config: 0,
            claims: Vec::new(),
            alts: Vec::new(),
        }),
    });
    // As in [`register`].
    crate::usb_authorization::confirm(&dev);
    DEVICES.lock().push(dev.clone());
    crate::usb_sysfs::publish_device(addr, &dev);
    Some(dev)
}

/// Forget `(controller, slot)` (`usb_disconnect`), freeing its device
/// number.
pub fn remove(controller: u8, slot: u8) -> Option<Arc<UsbDev>> {
    if let Some(dev) = find(controller, slot) {
        crate::usb_sysfs::unpublish_device(&dev);
    }
    let removed = {
        let mut g = DEVICES.lock();
        let i = g
            .iter()
            .position(|d| d.controller == controller && d.slot == slot)?;
        g.remove(i)
    };
    crate::usb2_lpm::device_removed(&removed);
    free_devnum(removed.busnum, removed.devnum);
    crate::usbfs::device_removed(&removed);
    Some(removed)
}

/// Forget every device on `controller` (controller recovery) but those in the
/// slots `keep`.
pub(crate) fn remove_controller(controller: u8, keep: &[u8]) -> Vec<Arc<UsbDev>> {
    let goes = |d: &Arc<UsbDev>| d.controller == controller && !keep.contains(&d.slot);
    // Children attach after their hubs: unpublish newest first.
    for dev in all().iter().rev().filter(|d| goes(d)) {
        crate::usb_sysfs::unpublish_device(dev);
    }
    let removed: Vec<Arc<UsbDev>> = {
        let mut g = DEVICES.lock();
        let (gone, stay): (Vec<_>, Vec<_>) = g.drain(..).partition(goes);
        *g = stay;
        gone
    };
    for d in &removed {
        free_devnum(d.busnum, d.devnum);
        crate::usbfs::device_removed(d);
    }
    removed
}

/// The record for `(controller, slot)`.
pub fn find(controller: u8, slot: u8) -> Option<Arc<UsbDev>> {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.controller == controller && d.slot == slot)
        .cloned()
}

/// `USB_CTRL_GET_TIMEOUT`: how long a device may take to answer after a sleep.
const ANSWER_MS: u64 = 5_000;
/// `usb_get_descriptor` asks this often after an error.
const DESCRIPTOR_TRIES: usize = 3;

/// How the device in a slot answers when it is asked for its descriptor.
enum Answer {
    Descriptor([u8; 18]),
    /// Somebody else uses its endpoint 0, so it is there.
    Busy,
    Nothing,
}

async fn ask(xhci: &Xhci, slot: u8) -> Answer {
    let deadline = narf_time::Deadline::after_ms(ANSWER_MS);
    // Another transfer on endpoint 0 (usbfs) goes first.
    let patience = narf_time::Deadline::after_ms(2_000);
    let mut errors = 0;
    loop {
        match xhci.get_device_descriptor(slot).await {
            Ok(descriptor) => return Answer::Descriptor(descriptor),
            Err(crate::xhci::XhciError::CmdTimeout) if !deadline.expired() => {}
            Err(crate::xhci::XhciError::CmdTimeout) => return Answer::Nothing,
            Err(crate::xhci::XhciError::NotReady) if !patience.expired() => {
                narf_time::sleep_ms(5).await;
            }
            Err(crate::xhci::XhciError::NotReady) => return Answer::Busy,
            Err(_) => {
                errors += 1;
                if errors >= DESCRIPTOR_TRIES {
                    return Answer::Nothing;
                }
            }
        }
    }
}

/// Whether the device that was enumerated in `slot` is still there, as
/// `finish_port_resume` asks after a sleep. A port with a new connection
/// (`reconnected`) may have another device of the same kind, so there
/// [`same_device`] compares the rest too.
pub(crate) async fn still_there(xhci: &Xhci, slot: u8, reconnected: bool) -> bool {
    let descriptor = match ask(xhci, slot).await {
        Answer::Descriptor(descriptor) => descriptor,
        Answer::Busy => return true,
        Answer::Nothing => return false,
    };
    let Some(dev) = find(xhci.id(), slot) else {
        return true;
    };
    if !reconnected {
        return crate::usb_authorization::same_descriptor(&dev.descriptor, &descriptor);
    }
    same_device(xhci, &dev, &descriptor).await
}

/// Whether `dev`, which was just reset and addressed, is the device that it
/// was before (`usb_reset_and_verify_device`).
pub(crate) async fn unchanged(xhci: &Xhci, dev: &UsbDev) -> bool {
    match ask(xhci, dev.slot).await {
        Answer::Descriptor(descriptor) => same_device(xhci, dev, &descriptor).await,
        Answer::Busy | Answer::Nothing => false,
    }
}

/// `descriptors_changed`, the other way round: whether the device in the slot
/// of `dev`, which gave `descriptor`, has all descriptors and the serial number
/// of `dev`. Two devices of a kind without a serial number look the same.
async fn same_device(xhci: &Xhci, dev: &UsbDev, descriptor: &[u8; 18]) -> bool {
    if !crate::usb_authorization::same_descriptor(&dev.descriptor, descriptor) {
        return false;
    }
    let slot = dev.slot;
    let bos = if dev.bcd_usb() >= 0x0201 {
        crate::bos::fetch(xhci, slot, crate::usb_quirks::of_dev(dev)).await
    } else {
        None
    };
    let mut configs = Vec::new();
    for index in 0..dev.configs.len() {
        configs.extend(fetch_config(xhci, slot, index as u8).await);
    }
    if !same_sets(dev, bos.as_ref(), &configs) {
        return false;
    }
    let serial = crate::hid::identity::fetch_product_string(xhci, slot, descriptor[16]);
    same_serial(dev.serial.as_deref(), serial).await
}

/// Whether `bos` and `configs` are the descriptor sets of `dev`.
pub(crate) fn same_sets(dev: &UsbDev, bos: Option<&crate::bos::Bos>, configs: &[Vec<u8>]) -> bool {
    bos.map(|b| &b.raw) == dev.bos.as_ref().map(|b| &b.raw) && configs == dev.configs
}

/// `descriptors_changed`: whether the serial number is the `known` one, by
/// `read`ing it again. One that the enumeration could not read tells nothing,
/// and is not read.
pub(crate) async fn same_serial(
    known: Option<&str>,
    read: impl core::future::Future<Output = Option<String>>,
) -> bool {
    match known {
        Some(known) => read.await.as_deref() == Some(known),
        None => true,
    }
}

/// The record named by bus and device number (usbfs's `BBB/DDD`).
pub fn find_by_number(busnum: u8, devnum: u8) -> Option<Arc<UsbDev>> {
    DEVICES
        .lock()
        .iter()
        .find(|d| d.busnum == busnum && d.devnum == devnum)
        .cloned()
}

/// Every registered device, in attach order.
pub fn all() -> Vec<Arc<UsbDev>> {
    DEVICES.lock().clone()
}

#[doc(hidden)]
pub fn __reset_for_test() {
    DEVICES.lock().clear();
    DEVMAPS.lock().clear();
}

/// Build a record from `spec` without registering it.
#[doc(hidden)]
pub fn __spec_for_test(spec: UsbDevSpec) -> UsbDev {
    UsbDev {
        controller: spec.controller,
        slot: spec.slot,
        generation: 1,
        busnum: spec.busnum,
        devnum: spec.devnum,
        root_port: spec.root_port,
        route: spec.route,
        devpath: spec.devpath,
        link: IrqSafeSpinLock::new(Link {
            speed: spec.speed,
            lanes: (1, 1),
        }),
        parent_slot: None,
        descriptor: spec.descriptor,
        parsed: parse_configs(
            &spec.descriptor,
            crate::usb_quirks::detect(&spec.descriptor, false),
            &spec.configs,
        ),
        configs: spec.configs,
        bos: None,
        usb2_lpm: None,
        usb3_lpm: None,
        manufacturer: None,
        product: None,
        serial: None,
        strings: Vec::new(),
        state: SharedRegistryLock::new(DevState {
            config: spec.config,
            claims: Vec::new(),
            alts: Vec::new(),
        }),
    }
}

/// Build and register a record from `spec`.
#[doc(hidden)]
pub fn __insert_for_test(spec: UsbDevSpec) -> Arc<UsbDev> {
    __insert_dev_for_test(__spec_for_test(spec))
}

/// Register `dev` (a [`__spec_for_test`] record the caller adjusted).
#[doc(hidden)]
pub fn __insert_dev_for_test(dev: UsbDev) -> Arc<UsbDev> {
    let dev = Arc::new(dev);
    DEVICES.lock().push(dev.clone());
    dev
}

/// Fields for [`__spec_for_test`] / [`__insert_for_test`].
#[doc(hidden)]
#[derive(Debug)]
pub struct UsbDevSpec {
    pub controller: u8,
    pub slot: u8,
    pub busnum: u8,
    pub devnum: u8,
    pub root_port: u8,
    pub route: Route,
    pub devpath: String,
    pub speed: PortSpeed,
    pub descriptor: [u8; 18],
    pub configs: Vec<Vec<u8>>,
    pub config: u8,
}
