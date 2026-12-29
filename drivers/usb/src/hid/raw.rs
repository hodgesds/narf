// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! usbhid: HID devices on USB, whatever host controller they are on (Linux
//! `drivers/hid/usbhid/hid-core.c`).
//!
//! Every HID-class interface that no driver of its own took binds through
//! [`bind_interface`]. The supervisor of an xHCI pumps it with [`pump_all`],
//! that of an EHCI, OHCI or UHCI with [`pump_legacy`]. The binding:
//!
//! - leaves devices alone that no HID driver is for ([`quirks::ignored`]);
//! - registers a [`narf_input::hid_device`] device with usbhid's
//!   identity (name, phys, uniq, bcdHID, country) and the report
//!   descriptor, corrected for the devices that need it
//!   ([`narf_hid::fixup`]);
//! - offers it to the drivers in `narf_input_driver` ([`HidDevice::bind`]).
//!   `playstation` takes Sony's controllers, and hid-generic makes evdev nodes
//!   of keyboards, mice, other game pads and the like. FIDO authenticators (page 0xF1D0) have none, and
//!   raw access through `/dev/hidrawN` is how browsers and libfido2 reach
//!   them;
//! - pumps its interrupt-IN endpoint into `report_in`;
//! - serves output and get/set report requests ([`UsbHidTransport`],
//!   `usbhid_output_report` / `usbhid_raw_request`).
//!
//! A boot keyboard whose report descriptor cannot be used goes to usbkbd
//! ([`super::usbkbd`]) instead, by the same steps and pumps, but without a HID
//! device.
//!
//! Interfaces that a driver of their own has bound (touch pads, tablets)
//! publish through the same registry from their own pumps.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use narf_hid::quirks::{self, Id};
use narf_hid::{FieldKind, ReportDescriptor};
use narf_input::hid_device::{self, HidDevice, HidInfo, HidIoError, HidTransport, ReportType};
use narf_lib::mutex::Mutex;
use narf_lib::sync::SharedRegistryLock;

use super::pump_gate::PumpGate;
use super::usbkbd;
use crate::device::{USBDevice, UsbError};
use crate::usbdev::{Owner, UsbDev};
use crate::xhci::{EndpointConfig, EndpointKind, Xhci, USB_REQ_GET_DESCRIPTOR};

const HID_INTERFACE_CLASS: u8 = 0x03;
const HID_DT_HID: u8 = 0x21;
const HID_DT_REPORT: u8 = 0x22;
const HID_REQ_GET_REPORT: u8 = 0x01;
const HID_REQ_SET_IDLE: u8 = 0x0a;
const HID_REQ_SET_REPORT: u8 = 0x09;
/// `USB_DIR_IN | USB_TYPE_CLASS | USB_RECIP_INTERFACE`.
const RT_CLASS_IFACE_IN: u8 = 0xa1;
/// `USB_DIR_OUT | USB_TYPE_CLASS | USB_RECIP_INTERFACE`.
const RT_CLASS_IFACE_OUT: u8 = 0x21;
/// `USB_DIR_IN | USB_TYPE_STANDARD | USB_RECIP_INTERFACE`.
const RT_STD_IFACE_IN: u8 = 0x81;
/// Largest single interrupt transfer the endpoint page carries.
const MAX_TRANSFER: usize = 4096;
/// `USB_CTRL_SET_TIMEOUT`: 5 s for an interrupt-OUT report.
const OUT_TIMEOUT_NS: u64 = 5_000_000_000;

/// The pieces of a HID interface's descriptors usbhid reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HidInterface {
    pub number: u8,
    pub subclass: u8,
    pub protocol: u8,
    /// `bcdHID` from the HID class descriptor.
    pub bcd_hid: u16,
    pub country: u8,
    /// `wDescriptorLength` of the report descriptor.
    pub report_len: u16,
    pub in_ep: EndpointConfig,
    pub out_ep: Option<EndpointConfig>,
}

/// Walk the configuration for the HID interface starting at `offset`:
/// its HID class descriptor, first interrupt-IN and first interrupt-OUT
/// endpoints (`usbhid_parse` / `usbhid_start`). `None` when it is not a
/// HID interface with a report descriptor and an interrupt-IN endpoint.
pub fn parse_interface(cfg: &[u8], offset: usize) -> Option<HidInterface> {
    let head = cfg.get(offset..offset + 9)?;
    if head[1] != 0x04 || head[5] != HID_INTERFACE_CLASS {
        return None;
    }
    let number = head[2];
    let mut hid: Option<(u16, u8, u16)> = None;
    let mut in_ep = None;
    let mut out_ep = None;
    let mut at = offset + usize::from(head[0]);
    while at + 2 <= cfg.len() {
        let len = usize::from(cfg[at]);
        if len < 2 || at + len > cfg.len() {
            break;
        }
        match cfg[at + 1] {
            0x04 => break, // next interface (or alternate setting)
            HID_DT_HID if len >= 9 && cfg[at + 6] == HID_DT_REPORT => {
                hid = Some((
                    u16::from_le_bytes([cfg[at + 2], cfg[at + 3]]),
                    cfg[at + 4],
                    u16::from_le_bytes([cfg[at + 7], cfg[at + 8]]),
                ));
            }
            0x05 if len >= 7 && cfg[at + 3] & 0x03 == 0x03 => {
                let addr = cfg[at + 2];
                let ep = EndpointConfig {
                    ep_addr: addr,
                    max_packet: u16::from_le_bytes([cfg[at + 4], cfg[at + 5]]) & 0x7ff,
                    kind: if addr & 0x80 != 0 {
                        EndpointKind::InterruptIn
                    } else {
                        EndpointKind::InterruptOut
                    },
                    interval: cfg[at + 6],
                    companion: None,
                };
                if addr & 0x80 != 0 {
                    in_ep.get_or_insert(ep);
                } else {
                    out_ep.get_or_insert(ep);
                }
            }
            _ => {}
        }
        at += len;
    }
    let (bcd_hid, country, report_len) = hid?;
    Some(HidInterface {
        number,
        subclass: head[6],
        protocol: head[7],
        bcd_hid,
        country,
        report_len,
        in_ep: in_ep?,
        out_ep,
    })
}

/// Offsets of every HID-class interface at alternate setting 0.
pub fn hid_interface_offsets(cfg: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 2 <= cfg.len() {
        let len = usize::from(cfg[at]);
        if len < 2 || at + len > cfg.len() {
            break;
        }
        if cfg[at + 1] == 0x04 && len >= 9 && cfg[at + 3] == 0 && cfg[at + 5] == HID_INTERFACE_CLASS
        {
            out.push(at);
        }
        at += len;
    }
    out
}

/// Interface `number` of `cfg`, at alternate setting 0.
pub(super) fn interface(cfg: &[u8], number: u8) -> Option<HidInterface> {
    let offsets = hid_interface_offsets(cfg).into_iter();
    let mut found = offsets.filter_map(|at| parse_interface(cfg, at));
    found.find(|hi| hi.number == number)
}

impl HidInterface {
    /// `USB_INTERFACE_SUBCLASS_BOOT` with the protocol of a keyboard or a
    /// mouse.
    fn is_boot_device(&self) -> bool {
        self.subclass == 1 && matches!(self.protocol, 1 | 2)
    }

    fn is_boot_keyboard(&self) -> bool {
        self.is_boot_device() && self.protocol == super::HID_PROTOCOL_KBD
    }
}

/// `hid_find_max_report(hid, HID_INPUT_REPORT, &insize)`: the longest
/// input report in bytes, counting the report-ID byte of a numbered one.
pub fn max_input_report(report_desc: &[u8]) -> usize {
    narf_hid::parse(report_desc).map_or(0, |desc| desc.max_report_len(FieldKind::Input))
}

/// The manufacturer and the product, as far as `dev` names them.
pub(super) fn maker_and_product(dev: &UsbDev) -> String {
    let mut name = dev.manufacturer.clone().unwrap_or_default();
    if let Some(p) = &dev.product {
        if !name.is_empty() {
            name.push(' ');
        }
        name.push_str(p);
    }
    truncate_to(&mut name, 127);
    name
}

/// usbhid's `hid->name`: manufacturer and product, else `HID vvvv:pppp`.
pub fn hid_name(dev: &UsbDev) -> String {
    let mut name = maker_and_product(dev);
    if name.is_empty() {
        name = format!("HID {:04x}:{:04x}", dev.vendor(), dev.product_id());
    }
    name
}

fn truncate_to(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

/// `usb_make_path` + `/input<n>`: `usb-<hcd bus name>-<devpath>/input<n>`.
pub fn hid_phys(bus_name: &str, dev: &UsbDev, iface: u8) -> String {
    let mut phys = format!("usb-{bus_name}-{}/input{iface}", dev.devpath);
    truncate_to(&mut phys, 63);
    phys
}

/// The xHCI's PCI slot name (`0000:c6:00.4`), the HCD's `bus_name`.
pub fn pci_slot_name(xhci: &Xhci) -> String {
    slot_name(xhci.bus_addr())
}

/// [`pci_slot_name`] of the controller at `addr`.
pub(crate) fn slot_name(addr: narf_bus::BusAddr) -> String {
    match addr {
        narf_bus::BusAddr::Pcie(a) => format!(
            "{:04x}:{:02x}:{:02x}.{}",
            a.segment, a.bus, a.device, a.function
        ),
        _ => String::from("narf"),
    }
}

/// The sysfs path (below `/sys`) of interface `iface` of `dev`:
/// `<dev>:<config>.<iface>` below the device. Empty for a device that is not
/// there.
pub fn interface_sysfs_path(dev: &UsbDev, iface: u8) -> String {
    crate::usb_sysfs::published_path(dev.controller, dev.slot).map_or_else(String::new, |path| {
        format!("{path}/{}:{}.{iface}", dev.name(), dev.config_value())
    })
}

fn io_error(e: UsbError) -> HidIoError {
    match e {
        UsbError::Stall => HidIoError::Stall,
        UsbError::StaleSlot => HidIoError::NoDevice,
        UsbError::Timeout => HidIoError::Timeout,
        _ => HidIoError::Io,
    }
}

/// The HID transport of one bound USB interface.
pub struct UsbHidTransport {
    usb: USBDevice,
    iface: u8,
    out_ep: Option<EndpointConfig>,
    /// `hdev->quirks`.
    flags: u32,
    /// Held for an interrupt-OUT transfer: the endpoint has one buffer, and
    /// a driver's reports may meet those of a hidraw client. The length of a
    /// report whose sender gave up on it, which still has that buffer.
    sending: Mutex<u32>,
    /// A reset of the device took the report that was under way.
    lost: AtomicBool,
    /// Closed when the interface is unbound.
    gate: PumpGate,
}

impl core::fmt::Debug for UsbHidTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UsbHidTransport")
            .field("usb", &self.usb)
            .field("iface", &self.iface)
            .finish_non_exhaustive()
    }
}

impl UsbHidTransport {
    fn new(usb: USBDevice, iface: u8, out_ep: Option<EndpointConfig>, flags: u32) -> Self {
        Self {
            usb,
            iface,
            out_ep,
            flags,
            sending: Mutex::new(0),
            lost: AtomicBool::new(false),
            gate: PumpGate::new(),
        }
    }

    fn device(&self) -> Result<&USBDevice, HidIoError> {
        if self.usb.is_current() && !self.gate.held(PumpGate::UNBOUND) {
            Ok(&self.usb)
        } else {
            Err(HidIoError::NoDevice)
        }
    }

    /// Wait for the report of `left` bytes that is under way on `ep`. After an
    /// error `left` is 0, unless the report still has the endpoint's buffer.
    async fn finish_out(&self, ep: EndpointConfig, left: &mut u32) -> Result<usize, HidIoError> {
        let deadline = now_ns().saturating_add(OUT_TIMEOUT_NS);
        loop {
            // The interface may be unbound, or the slot belong to another
            // device, after a wait.
            let usb = self.device()?;
            if self.lost.swap(false, Ordering::AcqRel) {
                *left = 0;
                return Err(HidIoError::Io);
            }
            let sent = usb.poll_interrupt_out(ep.dci(), *left);
            if let Some(sent) = sent.transpose() {
                *left = 0;
                return sent.map_err(io_error);
            }
            if now_ns() >= deadline {
                if usb.is_legacy() {
                    // Take the transfer back, so that the next one has room.
                    // An xHCI keeps it until the device has taken it.
                    *left = 0;
                    let _ = usb.clear_endpoint_halt(ep.ep_addr).await;
                }
                return Err(HidIoError::Timeout);
            }
            narf_scheduler::yield_now().await;
        }
    }
}

#[async_trait]
impl HidTransport for UsbHidTransport {
    /// `usbhid_output_report`: interrupt OUT, a leading 0 report ID not
    /// sent but counted.
    async fn output_report(&self, data: &[u8]) -> Result<usize, HidIoError> {
        if self.flags & quirks::NO_OUTPUT_REPORTS_ON_INTR_EP != 0 {
            return Err(HidIoError::Unsupported);
        }
        let Some(ep) = self.out_ep else {
            return Err(HidIoError::Unsupported);
        };
        let (payload, skipped) = match data.first() {
            Some(0) => (&data[1..], 1),
            _ => (data, 0),
        };
        if payload.is_empty() || payload.len() > MAX_TRANSFER {
            return Err(HidIoError::InvalidArgs);
        }
        let mut left = self.sending.lock().await;
        if *left != 0 {
            let earlier = self.finish_out(ep, &mut left).await;
            // What became of it is nobody's concern any more, if it is over.
            if *left != 0 {
                return earlier;
            }
        }
        self.lost.store(false, Ordering::Release);
        self.device()?
            .arm_interrupt_out(ep.dci(), payload)
            .map_err(io_error)?;
        *left = payload.len() as u32;
        self.finish_out(ep, &mut left).await.map(|n| n + skipped)
    }

    /// `usbhid_raw_request` → `usbhid_get_raw_report` /
    /// `usbhid_set_raw_report`. With report ID 0 the ID byte is not on
    /// the wire, but stays in `buf[0]` and is counted.
    async fn raw_request(
        &self,
        id: u8,
        buf: &mut [u8],
        kind: ReportType,
        set: bool,
    ) -> Result<usize, HidIoError> {
        let usb = self.device()?;
        if buf.is_empty() {
            return Err(HidIoError::InvalidArgs);
        }
        let value = (u16::from(kind.wire()) << 8) | u16::from(id);
        let index = u16::from(self.iface);
        let without_id =
            set && kind == ReportType::Output && self.flags & quirks::SKIP_OUTPUT_REPORT_ID != 0;
        buf[0] = if without_id { 0 } else { id };
        let skipped = usize::from(buf[0] == 0);
        let wire = &mut buf[skipped..];
        let n = if set {
            usb.control_out(RT_CLASS_IFACE_OUT, HID_REQ_SET_REPORT, value, index, wire)
                .await
        } else {
            usb.control_in(RT_CLASS_IFACE_IN, HID_REQ_GET_REPORT, value, index, wire)
                .await
        }
        .map_err(io_error)?;
        Ok(if n > 0 { n + skipped } else { n })
    }

    /// `usbhid_request`: on the interrupt OUT endpoint if there is one, else
    /// by SET_REPORT.
    async fn request_output(&self, id: u8, data: &mut [u8]) -> Result<usize, HidIoError> {
        let mut report = with_id_byte(id, data);
        match self.output_report(&report).await {
            Err(HidIoError::Unsupported) => {
                self.raw_request(id, &mut report, ReportType::Output, true)
                    .await
            }
            sent => sent,
        }
    }

    fn quirks(&self) -> u32 {
        self.flags
    }
}

/// A report with the byte for its id, which [`UsbHidTransport`] leaves out on
/// the wire when it is 0. `data` has it already unless `id` is 0.
pub(super) fn with_id_byte(id: u8, data: &[u8]) -> Vec<u8> {
    let mut report = Vec::with_capacity(1 + data.len());
    if id == 0 {
        report.push(0);
    }
    report.extend_from_slice(data);
    report
}

pub(crate) fn now_ns() -> u64 {
    narf_time::cycles_to_ns(narf_time::raw_cycles())
}

/// Who gets the reports of a bound interface.
#[derive(Debug)]
enum User {
    /// usbhid's device, for the HID drivers and `/dev/hidrawN`.
    Hid(Arc<HidDevice>),
    /// usbkbd.
    Keyboard(usbkbd::Keyboard),
}

impl User {
    fn report_in(&self, data: &[u8]) {
        match self {
            Self::Hid(dev) => dev.report_in(data),
            Self::Keyboard(keyboard) => keyboard.report(data),
        }
    }
}

/// One raw-bound interface.
#[derive(Debug)]
struct RawBinding {
    controller: u8,
    slot: u8,
    usb: USBDevice,
    /// `(parent hub slot, port)` behind a hub, kept out of idle suspend.
    hub_port: Option<(u8, u8)>,
    iface: u8,
    in_ep: EndpointConfig,
    in_len: u32,
    /// The interrupt endpoints as they were configured.
    eps: Vec<EndpointConfig>,
    transport: Arc<UsbHidTransport>,
    user: User,
}

static RAW: SharedRegistryLock<Vec<Arc<RawBinding>>> = SharedRegistryLock::new(Vec::new());

/// The bindings that `wanted` says, out of the list.
fn take(wanted: impl Fn(&RawBinding) -> bool) -> Vec<Arc<RawBinding>> {
    let mut all = RAW.lock();
    let (gone, keep) = core::mem::take(&mut *all)
        .into_iter()
        .partition(|b| wanted(b));
    *all = keep;
    gone
}

/// Why [`bind_interface`] did not bind.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RawError {
    /// Not a usable HID interface: no report descriptor, one that cannot be
    /// read or does not parse, or no interrupt IN.
    NotHid,
    /// Not a device for HID drivers (`hid_ignore`).
    Ignored,
    /// Another owner holds the interface.
    Claimed,
    /// The interface is not authorized (`usb_probe_interface`).
    Unauthorized,
    /// A control or endpoint operation failed.
    Transfer(UsbError),
}

/// The device that an interface is of, as `usbhid_probe` sees it.
struct Parent<'a> {
    usb: USBDevice,
    dev: &'a UsbDev,
    name: String,
    /// The controller's name (`usb_make_path`).
    bus_name: String,
}

impl<'a> Parent<'a> {
    fn of(dev: &'a UsbDev) -> Option<Self> {
        let mut usb = crate::device::in_slot(dev.controller, dev.slot, dev.root_port, dev.speed())?;
        usb.set_ids(dev.vendor(), dev.product_id());
        let controller = crate::usb_sysfs::bus_addr_of(dev.controller)?;
        (usb.generation() == dev.generation).then(|| Self {
            usb,
            dev,
            name: hid_name(dev),
            bus_name: slot_name(controller),
        })
    }

    fn id(&self) -> Id {
        Id {
            bus: narf_input::evdev::bus::USB,
            vendor: self.usb.vendor_id(),
            product: self.usb.product_id(),
        }
    }

    /// `hid_ignore`.
    fn ignored(&self, protocol: u8) -> bool {
        let details = quirks::Details {
            version: self.dev.bcd_device(),
            protocol: Some(protocol),
            name: &self.name,
        };
        quirks::ignored(self.id(), &details)
    }

    /// `usbhid_parse`: the report descriptor, corrected.
    async fn report_descriptor(&self, hi: &HidInterface) -> Result<Vec<u8>, RawError> {
        let len = usize::from(hi.report_len);
        if len == 0 || len > hid_device::HID_MAX_DESCRIPTOR_SIZE {
            return Err(RawError::NotHid);
        }
        let mut rdesc = alloc::vec![0u8; len];
        let mut tries = 4;
        // `hid_get_class_descriptor`
        let n = loop {
            tries -= 1;
            let got = self
                .usb
                .control_in(
                    RT_STD_IFACE_IN,
                    USB_REQ_GET_DESCRIPTOR,
                    u16::from(HID_DT_REPORT) << 8,
                    u16::from(hi.number),
                    &mut rdesc,
                )
                .await;
            match got {
                Ok(n) if n >= len || tries == 0 => break n.min(len),
                Err(e) if tries == 0 => return Err(RawError::Transfer(e)),
                _ => {}
            }
        };
        rdesc.truncate(n);
        narf_hid::fixup::apply(self.id(), Some(hi.number), &mut rdesc);
        Ok(rdesc)
    }

    fn hid_info(&self, hi: &HidInterface, report_descriptor: Vec<u8>) -> HidInfo {
        let id = self.id();
        HidInfo {
            bus: id.bus,
            vendor: u32::from(id.vendor),
            product: u32::from(id.product),
            version: u32::from(hi.bcd_hid),
            country: hi.country,
            name: self.name.clone(),
            phys: hid_phys(&self.bus_name, self.dev, hi.number),
            uniq: self.dev.serial.clone().unwrap_or_default(),
            report_descriptor,
            sysfs_parent: interface_sysfs_path(self.dev, hi.number),
        }
    }

    /// `hid_set_idle(dev, ifnum, 0, 0)`. Not every device answers it.
    async fn set_idle(&self, hi: &HidInterface) {
        let _ = self
            .usb
            .control_out(
                RT_CLASS_IFACE_OUT,
                HID_REQ_SET_IDLE,
                0,
                u16::from(hi.number),
                &[],
            )
            .await;
    }

    /// SET_PROTOCOL. A device may refuse it.
    async fn set_protocol(&self, iface: u8, protocol: u16) {
        let _ = self
            .usb
            .control_out(
                RT_CLASS_IFACE_OUT,
                super::HID_REQ_SET_PROTOCOL,
                protocol,
                u16::from(iface),
                &[],
            )
            .await;
    }

    /// `hid_post_reset`: whether the interface describes its reports as
    /// `before` the reset.
    async fn same_reports(&self, hi: &HidInterface, before: &[u8]) -> bool {
        self.report_descriptor(hi)
            .await
            .is_ok_and(|now| now == before)
    }

    /// `usbhid_probe` and `usbhid_start`: SET_IDLE(0), the report descriptor,
    /// the interrupt endpoints, the HID device and its input driver, and the
    /// first IN transfer.
    async fn start(&self, hi: &HidInterface) -> Result<(), RawError> {
        if self.ignored(hi.protocol) {
            return Err(RawError::Ignored);
        }
        let mut flags = quirks::lookup(self.id(), self.dev.bcd_device());
        if hi.is_boot_device() {
            // "Many keyboards and mice don't like to be polled for reports"
            flags |= quirks::NOGET;
        }
        let usb = &self.usb;
        self.set_idle(hi).await;
        let described = self.report_descriptor(hi).await;
        let rdesc = described.map_err(|_| RawError::NotHid)?;
        let parsed = narf_hid::parse(&rdesc).map_err(|_| RawError::NotHid)?;
        let full_speed = flags & quirks::FULLSPEED_INTERVAL != 0;
        let application = parsed.top_level_apps.first().copied();
        let polled = |mut ep: EndpointConfig| {
            ep.interval =
                super::params::interval(ep.interval, usb.speed(), full_speed, application);
            ep
        };
        let in_ep = polled(hi.in_ep);
        let mut eps = alloc::vec![in_ep];
        eps.extend(hi.out_ep.map(polled));
        configure(usb, &eps).await.map_err(RawError::Transfer)?;

        let in_len = parsed
            .max_report_len(FieldKind::Input)
            .max(usize::from(in_ep.max_packet))
            .clamp(1, MAX_TRANSFER) as u32;
        let transport = UsbHidTransport::new(usb.clone(), hi.number, hi.out_ep, flags);
        let transport = narf_lib::sync::shared_arc(transport);
        let dev = hid_device::register(self.hid_info(hi, rdesc), transport.clone());
        if hi.is_boot_keyboard() {
            // Before the input driver, which lights those that are to be on.
            if let Some(report) = leds_off(&parsed) {
                send_output(&dev, report).await;
            }
        }
        let binding = self.adopt(hi.number, eps, in_len, transport, User::Hid(dev.clone()));
        // Once the pump can find it, since a driver asks the device things.
        dev.bind();
        binding.begin().await?;
        self.note_bound(hi.number, &dev.sysfs_name());
        Ok(())
    }

    /// `usb_kbd_probe` for interface `iface` with the endpoint `ep`, which is
    /// a boot keyboard's.
    async fn start_keyboard(&self, iface: u8, ep: EndpointConfig) -> Result<(), RawError> {
        if self.ignored(super::HID_PROTOCOL_KBD) {
            return Err(RawError::Ignored);
        }
        // Linux does not ask for it. The reports of most keyboards look the
        // same in the report protocol, but not those of all.
        self.set_protocol(iface, super::HID_BOOT_PROTOCOL).await;
        configure(&self.usb, &[ep])
            .await
            .map_err(RawError::Transfer)?;
        let len = usize::from(ep.max_packet).clamp(1, usbkbd::REPORT_LEN) as u32;
        let flags = quirks::lookup(self.id(), self.dev.bcd_device());
        let transport = Arc::new(UsbHidTransport::new(self.usb.clone(), iface, None, flags));
        let user = User::Keyboard(usbkbd::Keyboard::register(self.dev, &self.bus_name));
        let binding = self.adopt(iface, alloc::vec![ep], len, transport, user);
        binding.begin().await?;
        narf_scheduler::spawn(light(binding));
        self.note_bound(iface, "usbkbd");
        Ok(())
    }

    /// Enter a binding, whose interrupt-IN endpoint is the first of `eps`.
    fn adopt(
        &self,
        iface: u8,
        eps: Vec<EndpointConfig>,
        in_len: u32,
        transport: Arc<UsbHidTransport>,
        user: User,
    ) -> Arc<RawBinding> {
        let binding = Arc::new(RawBinding {
            controller: self.usb.controller_id(),
            slot: self.usb.slot_id(),
            usb: self.usb.clone(),
            hub_port: self.dev.hub_port(),
            iface,
            in_ep: eps[0],
            in_len,
            eps,
            transport,
            user,
        });
        RAW.lock().push(binding.clone());
        binding
    }

    fn note_bound(&self, iface: u8, what: &str) {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  usb-hid: {} iface={} on {}-{} ({})",
            what,
            iface,
            self.bus_name,
            self.dev.devpath,
            self.name
        );
    }
}

/// `usb_kbd_event` and `usb_kbd_led`: send usbkbd's LEDs, as long as the
/// interface is bound.
async fn light(binding: Arc<RawBinding>) {
    let User::Keyboard(keyboard) = &binding.user else {
        return;
    };
    let transport = &binding.transport;
    let due = || {
        let gone = transport.gate.held(PumpGate::UNBOUND);
        if gone {
            Some(None)
        } else {
            keyboard.leds_due().map(Some)
        }
    };
    while let Some(Some(leds)) = usbkbd::CHANGED.wait(None, due).await {
        let mut report = [0, leds];
        let _ = transport
            .raw_request(0, &mut report, ReportType::Output, true)
            .await;
    }
}

/// `configure_endpoints`, after the requests on endpoint 0 before it: another
/// interface's input driver may be setting its LEDs or modes.
async fn configure(usb: &USBDevice, eps: &[EndpointConfig]) -> Result<(), UsbError> {
    let patience = crate::device::control_patience();
    loop {
        let result = usb.configure_endpoints(eps).await;
        let Err(e) = result else {
            return result;
        };
        // One that is there already stays refused.
        let there = eps.iter().any(|ep| usb.endpoint_kind(ep.dci()).is_some());
        if there || !crate::device::next_turn(e, &patience).await {
            return result;
        }
    }
}

/// The output report that turns a keyboard's LEDs off, id first. "Some
/// keyboards don't work until their LEDs have been set"
/// (`usbhid_set_leds`).
pub(super) fn leds_off(parsed: &ReportDescriptor) -> Option<Vec<u8>> {
    let num_lock = parsed.fields.iter().find(|field| {
        field.kind == FieldKind::Output
            && field
                .as_linux
                .usage_ranges
                .iter()
                .any(|&(page, first, last)| page == 0x08 && (first..=last).contains(&1))
    })?;
    let id = num_lock.report_id;
    let len = parsed.report_body_bits(id, FieldKind::Output).div_ceil(8) as usize;
    let mut report = alloc::vec![0u8; 1 + len];
    report[0] = id;
    Some(report)
}

/// `usbhid_submit_report` of an output report, id first.
async fn send_output(dev: &HidDevice, mut report: Vec<u8>) {
    let id = report[0];
    let start = usize::from(id == 0);
    let _ = dev
        .transport()
        .request_output(id, &mut report[start..])
        .await;
}

/// Bind the HID interface at `offset` of `cfg` (the active
/// configuration), and claim it. usbkbd gets what usbhid cannot use.
pub async fn bind_interface(usb: &UsbDev, cfg: &[u8], offset: usize) -> Result<(), RawError> {
    let &number = cfg.get(offset + 2).ok_or(RawError::NotHid)?;
    if !crate::usb_authorization::interface_authorized(usb, number) {
        return Err(RawError::Unauthorized);
    }
    let parent = Parent::of(usb).ok_or(RawError::Transfer(UsbError::StaleSlot))?;
    if let Some(hi) = parse_interface(cfg, offset) {
        let bound = claimed(usb, number, USBHID, parent.start(&hi)).await;
        if bound != Err(RawError::NotHid) {
            return bound;
        }
    }
    let (number, ep) = usbkbd::parse_interface(cfg, offset).ok_or(RawError::NotHid)?;
    let start = parent.start_keyboard(number, ep);
    claimed(usb, number, USBKBD, start).await
}

const USBHID: &str = "usbhid";
const USBKBD: &str = "usbkbd";

/// `start` interface `iface` of `usb` with a claim of it for `driver`, which it
/// keeps if that works.
async fn claimed(
    usb: &UsbDev,
    iface: u8,
    driver: &'static str,
    start: impl core::future::Future<Output = Result<(), RawError>>,
) -> Result<(), RawError> {
    let owner = Owner::Driver(driver);
    usb.claim(iface, owner.clone())
        .map_err(|_| RawError::Claimed)?;
    let result = start.await;
    if result.is_err() {
        usb.release(iface, &owner);
    }
    result
}

/// Bind every HID interface of the active configuration that nobody
/// claimed. Returns how many bound.
pub async fn bind_unclaimed(usb: &UsbDev) -> usize {
    let Some(cfg) = usb.active_config().map(|c| c.to_vec()) else {
        return 0;
    };
    let mut bound = 0;
    for offset in hid_interface_offsets(&cfg) {
        let number = cfg[offset + 2];
        if usb.owner(number).is_some() {
            continue;
        }
        if bind_interface(usb, &cfg, offset).await.is_ok() {
            bound += 1;
        }
    }
    bound
}

impl RawBinding {
    fn owner(&self) -> Owner {
        Owner::Driver(match self.user {
            User::Hid(_) => USBHID,
            User::Keyboard(_) => USBKBD,
        })
    }

    /// The first IN transfer. If it cannot be posted, the binding ends.
    async fn begin(&self) -> Result<(), RawError> {
        let armed = self.usb.arm_interrupt_in(self.in_ep.dci(), self.in_len);
        if armed.is_err() {
            take(|b| core::ptr::eq(b, self));
            self.stop().await;
        }
        armed.map(|_| ()).map_err(RawError::Transfer)
    }

    /// Hand every report that has arrived to the device, through `buf`. How
    /// many there were, and whether the endpoint failed.
    fn drain(&self, buf: &mut [u8; MAX_TRANSFER]) -> (usize, bool) {
        let Some(_pass) = self.transport.gate.enter() else {
            // Unbound, or somebody else does it.
            return (0, false);
        };
        let dci = self.in_ep.dci();
        let window = &mut buf[..self.in_len as usize];
        let mut reports = 0;
        loop {
            match self.usb.poll_interrupt_in(dci, window) {
                Ok(Some(n)) => {
                    self.user.report_in(&window[..n.min(window.len())]);
                    reports += 1;
                }
                // xHCI posts the next transfer itself.
                Ok(None) if !self.usb.is_legacy() => return (reports, false),
                Ok(None) => {
                    // Already posted, or posted now.
                    let armed = self.usb.arm_interrupt_in(dci, self.in_len).is_ok();
                    return (reports, !armed);
                }
                Err(_) => return (reports, true),
            }
        }
    }

    /// Start the endpoint of an EHCI, OHCI or UHCI again after an error
    /// (`hid_reset` with `HID_CLEAR_HALT`).
    async fn restart(&self) {
        let dci = self.in_ep.dci();
        if self.transport.gate.held(PumpGate::UNBOUND) {
            return;
        }
        if self.usb.endpoint_halted(dci) {
            let _ = self.usb.clear_endpoint_halt(self.in_ep.ep_addr).await;
        }
        if let Some(_pass) = self.transport.gate.enter() {
            let _ = self.usb.arm_interrupt_in(dci, self.in_len);
        }
    }

    /// `hid_reset_resume`: the interface is started again after a reset of the
    /// device, in the slot that it had. False if it is another one now or does
    /// not answer, and for usbkbd, which has no `reset_resume`.
    async fn reset_resume(&self, parent: &Parent<'_>, cfg: &[u8]) -> bool {
        self.transport.lost.store(true, Ordering::Release);
        let User::Hid(dev) = &self.user else {
            return false;
        };
        let Some(hi) = interface(cfg, self.iface) else {
            return false;
        };
        let before = &dev.info().report_descriptor;
        if !parent.same_reports(&hi, before).await {
            return false;
        }
        parent.set_idle(&hi).await;
        let dci = self.in_ep.dci();
        if configure(&self.usb, &self.eps).await.is_err()
            || self.usb.arm_interrupt_in(dci, self.in_len).is_err()
        {
            return false;
        }
        dev.reset_resume();
        true
    }

    /// The end of the binding: the pump and the raw users stay out from here
    /// on, and the device is gone.
    fn unregister(&self) {
        self.transport.gate.hold(PumpGate::UNBOUND);
        match &self.user {
            User::Hid(dev) => hid_device::unregister(dev),
            User::Keyboard(keyboard) => keyboard.unregister(),
        }
    }

    /// [`Self::unregister`], and `usb_disable_interface`: what is posted on
    /// the endpoints is taken back. On an xHCI it goes with the endpoints.
    async fn stop(&self) {
        self.unregister();
        // Who waits for a report on its way out sees that and gives up.
        let _turn = self.transport.sending.lock().await;
        if let Some(ep) = self.transport.out_ep {
            self.usb.disarm_interrupt(ep.dci()).await;
        }
        self.usb.disarm_interrupt(self.in_ep.dci()).await;
    }
}

fn bindings_on(controller: u8) -> Vec<Arc<RawBinding>> {
    RAW.lock()
        .iter()
        .filter(|b| b.controller == controller)
        .cloned()
        .collect()
}

/// Drain every interface bound here on `xhci` into its device's
/// `report_in`. Called from the supervisor's pump.
pub fn pump_all(xhci: &Xhci) -> usize {
    let targets = bindings_on(xhci.id());
    if targets.is_empty() {
        return 0;
    }
    let mut buf = [0u8; MAX_TRANSFER];
    targets.iter().map(|b| b.drain(&mut buf).0).sum()
}

#[inline(never)]
fn drain_legacy(targets: &[Arc<RawBinding>]) -> Vec<Arc<RawBinding>> {
    let mut buf = [0u8; MAX_TRANSFER];
    targets
        .iter()
        .filter(|b| b.drain(&mut buf).1)
        .cloned()
        .collect()
}

/// [`pump_all`] for the EHCI, OHCI or UHCI controller `controller`, whose
/// supervisor calls it. An endpoint that failed is started again.
pub(crate) async fn pump_legacy(controller: u8) {
    let targets = bindings_on(controller);
    if targets.is_empty() {
        return;
    }
    for failed in drain_legacy(&targets) {
        failed.restart().await;
    }
}

/// The part of [`pump_legacy`] that does not wait, for a supervisor that waits
/// for something else. An endpoint that failed is started again by the next
/// [`pump_legacy`].
pub(crate) fn pump_legacy_reports(controller: u8) {
    let targets = bindings_on(controller);
    if !targets.is_empty() {
        let _ = drain_legacy(&targets);
    }
}

/// Unbind the interfaces of `(controller, slot)`. Their claims stay.
pub async fn detach(controller: u8, slot: u8) {
    for b in take(|b| b.controller == controller && b.slot == slot) {
        b.stop().await;
    }
    unpublish(controller, slot);
}

/// Unbind interface `iface` alone (usbfs DISCONNECT,
/// `usb_driver_release_interface`), releasing its claim. Returns whether
/// one was bound. On an xHCI its armed interrupt TRB stays posted until the
/// caller reprograms the endpoints.
pub async fn unbind_interface(controller: u8, slot: u8, iface: u8) -> bool {
    let gone = take(|b| b.controller == controller && b.slot == slot && b.iface == iface);
    for b in &gone {
        b.stop().await;
    }
    if gone.is_empty() {
        return false;
    }
    if let Some(usb) = crate::usbdev::find(controller, slot) {
        gone.iter().for_each(|b| {
            usb.release(iface, &b.owner());
        });
    }
    true
}

/// Unbind every interface of `dev`, whose slot is about to go or is gone
/// (Linux `unbind_marked_interfaces`), and give their numbers. Unlike
/// [`detach`] it does not wait for a report on its way out: that one may itself
/// wait for the end of a system sleep.
pub(crate) fn drop_bindings(dev: &UsbDev) -> Vec<u8> {
    let gone = take(|b| b.controller == dev.controller && b.slot == dev.slot);
    let mut ifaces = Vec::new();
    for b in gone {
        b.unregister();
        dev.release(b.iface, &b.owner());
        ifaces.push(b.iface);
    }
    ifaces
}

/// `hid_reset_resume` for the interfaces of `dev` that are bound here. Those
/// that cannot go on are unbound. Gives their numbers.
pub(crate) async fn reset_resume(dev: &UsbDev, cfg: &[u8]) -> Vec<u8> {
    let of_dev = |b: &RawBinding| b.controller == dev.controller && b.slot == dev.slot;
    let bindings: Vec<Arc<RawBinding>> = {
        let all = RAW.lock();
        all.iter().filter(|b| of_dev(b)).cloned().collect()
    };
    if bindings.is_empty() {
        return Vec::new();
    }
    let parent = Parent::of(dev);
    let mut failed = Vec::new();
    for binding in bindings {
        let done = match &parent {
            Some(parent) => binding.reset_resume(parent, cfg).await,
            None => false,
        };
        if !done {
            failed.push(binding.iface);
        }
    }
    for b in take(|b| of_dev(b) && failed.contains(&b.iface)) {
        b.unregister();
        // Its endpoints may be there already. A new binding configures them.
        let dcis: Vec<u8> = b
            .eps
            .iter()
            .map(|ep| ep.dci())
            .filter(|&dci| b.usb.endpoint_kind(dci).is_some())
            .collect();
        if !dcis.is_empty() {
            let _ = b.usb.drop_endpoints(&dcis).await;
        }
        dev.release(b.iface, &b.owner());
    }
    failed
}

/// The same for interface `iface` of `dev`, which a driver of its own has
/// bound and [`publish`]ed. That driver has yet to arm the interrupt endpoint.
/// `None` if the interface cannot go on.
pub(super) async fn restart_published(dev: &UsbDev, cfg: &[u8], iface: u8) -> Option<HidInterface> {
    let hi = interface(cfg, iface)?;
    let parent = Parent::of(dev)?;
    let before = {
        let all = PUBLISHED.lock();
        let found = all
            .iter()
            .find(|p| (p.controller, p.slot) == (dev.controller, dev.slot));
        found.map(|p| p.raw.0.clone())
    };
    if let Some(before) = before {
        if !parent
            .same_reports(&hi, &before.info().report_descriptor)
            .await
        {
            return None;
        }
    }
    parent
        .set_protocol(hi.number, super::HID_REPORT_PROTOCOL)
        .await;
    parent.set_idle(&hi).await;
    let mut eps = alloc::vec![hi.in_ep];
    eps.extend(hi.out_ep);
    configure(&parent.usb, &eps).await.ok()?;
    Some(hi)
}

/// Unbind the interfaces on `controller` (controller recovery), but those of
/// the devices in the slots `keep` stay.
pub fn detach_all(controller: u8, keep: &[u8]) {
    for b in take(|b| b.controller == controller && !keep.contains(&b.slot)) {
        b.unregister();
    }
    withdraw(|p| p.controller == controller && !keep.contains(&p.slot));
}

/// Drain the endpoint of the binding behind `dev`, for a caller
/// that waits on its reports synchronously (the CTAPHID pipe).
pub fn pump_device(dev: &Arc<HidDevice>) -> usize {
    let target = RAW
        .lock()
        .iter()
        .find(|b| matches!(&b.user, User::Hid(d) if Arc::ptr_eq(d, dev)))
        .cloned();
    let Some(target) = target else {
        return 0;
    };
    let mut buf = [0u8; MAX_TRANSFER];
    target.drain(&mut buf).0
}

/// The HID device of an interface that a driver of its own has bound, for the
/// drivers whose bindings do not keep it.
struct Published {
    controller: u8,
    slot: u8,
    raw: Arc<RawHidHandle>,
}

static PUBLISHED: SharedRegistryLock<Vec<Published>> = SharedRegistryLock::new(Vec::new());

/// Remove the published devices that `gone` says, outside the lock.
fn withdraw(gone: impl Fn(&Published) -> bool) {
    let removed: Vec<Published> = {
        let mut all = PUBLISHED.lock();
        let (removed, keep) = core::mem::take(&mut *all).into_iter().partition(gone);
        *all = keep;
        removed
    };
    drop(removed);
}

/// Remove the HID device [`publish`]ed for `(controller, slot)`: its driver
/// has let go of it.
pub(crate) fn unpublish(controller: u8, slot: u8) {
    withdraw(|p| (p.controller, p.slot) == (controller, slot));
}

/// [`register_binder_interface`] for a driver that hands its reports to
/// [`tee`]: one interface of the device in `slot`. The HID device goes when
/// the slot is detached.
pub async fn publish(xhci: &Xhci, slot: u8, iface: u8) {
    let Some(raw) = register_binder_interface(xhci, slot, iface).await else {
        return;
    };
    let controller = xhci.id();
    // Bound again without a detach in between.
    unpublish(controller, slot);
    PUBLISHED.lock().push(Published {
        controller,
        slot,
        raw: Arc::new(raw),
    });
}

/// Hand one input report of the interface [`publish`]ed for `slot` to its raw
/// users.
pub fn tee(controller: u8, slot: u8, report: &[u8]) {
    let raw = PUBLISHED
        .lock()
        .iter()
        .find(|p| (p.controller, p.slot) == (controller, slot))
        .map(|p| p.raw.clone());
    if let Some(raw) = raw {
        raw.report_in(report);
    }
}

/// A HID device an input binder owns, unregistered when the binding
/// is dropped.
#[derive(Debug)]
pub struct RawHidHandle(Arc<HidDevice>);

impl RawHidHandle {
    /// Tee one input report into the device's raw stream.
    pub fn report_in(&self, data: &[u8]) {
        self.0.report_in(data);
    }

    pub fn device(&self) -> &Arc<HidDevice> {
        &self.0
    }
}

impl Drop for RawHidHandle {
    fn drop(&mut self) {
        hid_device::unregister(&self.0);
    }
}

/// Publish interface `iface` of `(xhci, slot)` — which an input binder
/// (boot keyboard, …) has just bound in configuration index 0 — as a HID
/// device too, as usbhid and hid-input share one `hid_device` in Linux.
/// The binder keeps the endpoint and tees its reports through the
/// returned handle. Output reports take the SET_REPORT path, because
/// the binder configures no interrupt-OUT endpoint. `None` when the
/// interface has no report descriptor to publish.
pub async fn register_binder_interface(xhci: &Xhci, slot: u8, iface: u8) -> Option<RawHidHandle> {
    let usb = crate::usbdev::find(xhci.id(), slot)?;
    let cfg = usb.configs.first()?.clone();
    let config_value = *cfg.get(5)?;
    let hi = interface(&cfg, iface)?;
    if hi.report_len == 0 || usize::from(hi.report_len) > hid_device::HID_MAX_DESCRIPTOR_SIZE {
        return None;
    }
    // The binder has just set this configuration; record it before the
    // claim so recording it again later keeps the claim.
    usb.set_config_value(config_value);
    let _ = usb.claim(iface, Owner::Driver(USBHID));
    let parent = Parent::of(&usb)?;
    let rdesc = parent.report_descriptor(&hi).await.ok()?;
    let transport = UsbHidTransport::new(
        parent.usb.clone(),
        iface,
        None,
        quirks::lookup(parent.id(), usb.bcd_device()),
    );
    Some(RawHidHandle(hid_device::register(
        parent.hid_info(&hi, rdesc),
        narf_lib::sync::shared_arc(transport),
    )))
}

/// Hub ports with raw-bound devices on `controller`: an authenticator
/// waiting for a touch must not be idle-suspended.
pub fn hub_ports(controller: u8) -> Vec<(u8, u8)> {
    RAW.lock()
        .iter()
        .filter(|b| b.controller == controller)
        .filter_map(|b| b.hub_port)
        .collect()
}

/// Whether raw HID drives interface `iface` of `(controller, slot)`.
pub fn binds_interface(controller: u8, slot: u8, iface: u8) -> bool {
    RAW.lock()
        .iter()
        .any(|b| b.controller == controller && b.slot == slot && b.iface == iface)
}

/// Whether `(controller, slot)` has a raw-bound interface (the idle
/// suspend pass keeps such devices awake).
pub fn has_binding(controller: u8, slot: u8) -> bool {
    RAW.lock()
        .iter()
        .any(|b| b.controller == controller && b.slot == slot)
}

#[doc(hidden)]
pub fn __bound_ifaces_for_test(controller: u8, slot: u8) -> Vec<u8> {
    RAW.lock()
        .iter()
        .filter(|b| b.controller == controller && b.slot == slot)
        .map(|b| b.iface)
        .collect()
}
