// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! usbhid: HID devices on USB, whatever host controller they are on (Linux
//! `drivers/hid/usbhid/hid-core.c`).
//!
//! Every HID-class interface that no driver of its own took binds through
//! [`bind_interface`] (xHCI) or [`bind_legacy`] (EHCI, OHCI and UHCI). The
//! binding:
//!
//! - leaves devices alone that no HID driver is for ([`quirks::ignored`]);
//! - registers a [`narf_input::hid_device`] device with usbhid's
//!   identity (name, phys, uniq, bcdHID, country) and the report
//!   descriptor, corrected for the devices that need it
//!   ([`narf_hid::fixup`]);
//! - offers it to hid-generic, which makes evdev nodes of keyboards, mice,
//!   game pads and the like. FIDO authenticators (page 0xF1D0) have none, and
//!   raw access through `/dev/hidrawN` is how browsers and libfido2 reach
//!   them;
//! - pumps its interrupt-IN endpoint into `report_in`;
//! - serves output and get/set report requests ([`UsbHidTransport`],
//!   `usbhid_output_report` / `usbhid_raw_request`).
//!
//! Interfaces that a driver of their own has bound (touch pads, tablets, a
//! boot keyboard whose descriptor cannot be used) publish through the same
//! registry from their own pumps.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_hid::quirks::{self, Id};
use narf_hid::{FieldKind, ReportDescriptor};
use narf_input::hid_device::{self, HidDevice, HidInfo, HidIoError, HidTransport, ReportType};
use narf_lib::mutex::Mutex;
use narf_lib::sync::IrqSafeSpinLock;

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

/// Whether `cfg` has nothing but HID interfaces.
pub(crate) fn is_only_hid(cfg: &[u8]) -> bool {
    crate::usbdev::interfaces_of(cfg)
        .iter()
        .all(|i| i.class == HID_INTERFACE_CLASS)
}

/// `hid_find_max_report(hid, HID_INPUT_REPORT, &insize)`: the longest
/// input report in bytes, counting the report-ID byte of a numbered one.
pub fn max_input_report(report_desc: &[u8]) -> usize {
    narf_hid::parse(report_desc).map_or(0, |desc| desc.max_report_len(FieldKind::Input))
}

/// usbhid's `hid->name`: manufacturer and product, else `HID vvvv:pppp`.
pub fn hid_name(dev: &UsbDev) -> String {
    name_of(
        dev.manufacturer.as_deref(),
        dev.product.as_deref(),
        (dev.vendor(), dev.product_id()),
    )
}

pub(super) fn name_of(
    manufacturer: Option<&str>,
    product: Option<&str>,
    ids: (u16, u16),
) -> String {
    let mut name = String::from(manufacturer.unwrap_or(""));
    if let Some(p) = product {
        if !name.is_empty() {
            name.push(' ');
        }
        name.push_str(p);
    }
    if name.is_empty() {
        name = format!("HID {:04x}:{:04x}", ids.0, ids.1);
    }
    truncate_to(&mut name, 127);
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
pub fn hid_phys(pci_slot: &str, dev: &UsbDev, iface: u8) -> String {
    phys_of(pci_slot, &dev.devpath, iface)
}

pub(super) fn phys_of(bus_name: &str, devpath: &str, iface: u8) -> String {
    let mut phys = format!("usb-{bus_name}-{devpath}/input{iface}");
    truncate_to(&mut phys, 63);
    phys
}

/// The xHCI's PCI slot name (`0000:c6:00.4`), the HCD's `bus_name`.
pub fn pci_slot_name(xhci: &Xhci) -> String {
    bus_name(xhci.bus_addr())
}

pub(super) fn bus_name(controller: narf_bus::BusAddr) -> String {
    match controller {
        narf_bus::BusAddr::Pcie(a) => format!(
            "{:04x}:{:02x}:{:02x}.{}",
            a.segment, a.bus, a.device, a.function
        ),
        _ => String::from("narf"),
    }
}

/// The sysfs path (below `/sys`) of a USB interface: the xHCI's PCI
/// kobject as `filesystem::sysfs` names it (`devices/pciSSSS:BB/` +
/// slot), then `usbN/<dev>/<dev>:<config>.<iface>` as Linux names
/// them.
pub fn interface_sysfs_path(xhci: &Xhci, dev: &UsbDev, config: u8, iface: u8) -> String {
    let pci = match xhci.bus_addr() {
        narf_bus::BusAddr::Pcie(a) => format!(
            "devices/pci{:04x}:{:02x}/{}",
            a.segment,
            a.bus,
            pci_slot_name(xhci)
        ),
        _ => String::from("devices/platform/narf-usb"),
    };
    let name = dev.name();
    format!("{pci}/usb{}/{name}/{name}:{config}.{iface}", dev.busnum)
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
    /// Held for one transfer: the endpoint takes one at a time.
    out_turn: Mutex<()>,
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
            out_turn: Mutex::new(()),
        }
    }

    fn device(&self) -> Result<&USBDevice, HidIoError> {
        if self.usb.is_current() {
            Ok(&self.usb)
        } else {
            Err(HidIoError::NoDevice)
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
        let dci = ep.dci();
        let _turn = self.out_turn.lock().await;
        let usb = self.device()?;
        usb.arm_interrupt_out(dci, payload).map_err(io_error)?;
        let deadline = now_ns().saturating_add(OUT_TIMEOUT_NS);
        loop {
            match usb.poll_interrupt_out(dci, payload.len() as u32) {
                Ok(Some(n)) => return Ok(n + skipped),
                Ok(None) => {}
                Err(e) => return Err(io_error(e)),
            }
            if now_ns() >= deadline {
                if usb.is_legacy() {
                    // Take the transfer back, so that the next one has room.
                    let _ = usb.clear_endpoint_halt(ep.ep_addr).await;
                }
                return Err(HidIoError::Timeout);
            }
            narf_scheduler::yield_now().await;
        }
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
    dev: Arc<HidDevice>,
}

static RAW: IrqSafeSpinLock<Vec<Arc<RawBinding>>> = IrqSafeSpinLock::new(Vec::new());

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
    /// Not a usable HID interface: no report descriptor, one that does not
    /// parse, or no interrupt IN.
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

/// What `usbhid_probe` takes from the device its interface is of.
struct Parent {
    usb: USBDevice,
    bcd_device: u16,
    name: String,
    /// The controller's name and the ports from there (`usb_make_path`).
    bus_name: String,
    devpath: String,
    uniq: String,
    /// The interface's directory in sysfs, empty without one.
    sysfs_parent: String,
    hub_port: Option<(u8, u8)>,
}

impl Parent {
    fn of(xhci: &Xhci, usb: &UsbDev, iface: u8) -> Option<Self> {
        let controller = crate::xhci::controller_by_id(xhci.id())?;
        let mut handle = USBDevice::new(controller, usb.slot, usb.root_port, usb.speed);
        handle.set_ids(usb.vendor(), usb.product_id());
        (handle.generation() == usb.generation).then(|| Self {
            usb: handle,
            bcd_device: usb.bcd_device(),
            name: hid_name(usb),
            bus_name: pci_slot_name(xhci),
            devpath: usb.devpath.clone(),
            uniq: usb.serial.clone().unwrap_or_default(),
            sysfs_parent: interface_sysfs_path(xhci, usb, usb.config_value(), iface),
            hub_port: usb.hub_port(),
        })
    }

    fn id(&self) -> Id {
        Id {
            bus: narf_input::evdev::bus::USB,
            vendor: self.usb.vendor_id(),
            product: self.usb.product_id(),
        }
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
            phys: phys_of(&self.bus_name, &self.devpath, hi.number),
            uniq: self.uniq.clone(),
            report_descriptor,
            sysfs_parent: self.sysfs_parent.clone(),
        }
    }

    /// LINUX-GAP: a boot keyboard whose report descriptor cannot be used
    /// still types, by the boot protocol, whose one report is always the same.
    async fn boot_keyboard(&self, hi: &HidInterface) -> Option<(Vec<u8>, ReportDescriptor)> {
        self.usb
            .control_out(
                RT_CLASS_IFACE_OUT,
                super::HID_REQ_SET_PROTOCOL,
                super::HID_BOOT_PROTOCOL,
                u16::from(hi.number),
                &[],
            )
            .await
            .ok()?;
        let parsed = narf_hid::parse(BOOT_KEYBOARD).ok()?;
        Some((BOOT_KEYBOARD.to_vec(), parsed))
    }

    /// `usbhid_probe` and `usbhid_start`: SET_IDLE(0), the report descriptor,
    /// the interrupt endpoints, the HID device and its input driver, and the
    /// first IN transfer.
    async fn start(&self, hi: &HidInterface) -> Result<Arc<HidDevice>, RawError> {
        let id = self.id();
        let details = quirks::Details {
            version: self.bcd_device,
            protocol: Some(hi.protocol),
            name: &self.name,
        };
        if quirks::ignored(id, &details) {
            return Err(RawError::Ignored);
        }
        let mut flags = quirks::lookup(id, self.bcd_device);
        if hi.is_boot_device() {
            // "Many keyboards and mice don't like to be polled for reports"
            flags |= quirks::NOGET;
        }
        let usb = &self.usb;
        // hid_set_idle(dev, ifnum, 0, 0), result ignored.
        let _ = usb
            .control_out(
                RT_CLASS_IFACE_OUT,
                HID_REQ_SET_IDLE,
                0,
                u16::from(hi.number),
                &[],
            )
            .await;
        let described = self.report_descriptor(hi).await.and_then(|rdesc| {
            let parsed = narf_hid::parse(&rdesc).map_err(|_| RawError::NotHid)?;
            Ok((rdesc, parsed))
        });
        let (rdesc, parsed) = match described {
            Ok(described) => described,
            Err(e) if hi.is_boot_keyboard() => self.boot_keyboard(hi).await.ok_or(e)?,
            Err(e) => return Err(e),
        };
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
        let dev = hid_device::register(self.hid_info(hi, rdesc), Arc::new(transport));
        dev.bind();
        let binding = Arc::new(RawBinding {
            controller: usb.controller_id(),
            slot: usb.slot_id(),
            usb: usb.clone(),
            hub_port: self.hub_port,
            iface: hi.number,
            in_ep,
            in_len,
            dev: dev.clone(),
        });
        RAW.lock().push(binding.clone());
        if let Err(e) = usb.arm_interrupt_in(in_ep.dci(), in_len) {
            take(|b| core::ptr::eq(b, Arc::as_ptr(&binding)));
            hid_device::unregister(&dev);
            return Err(RawError::Transfer(e));
        }
        if hi.is_boot_keyboard() {
            if let Some(report) = leds_off(&parsed) {
                narf_scheduler::spawn(send_output(dev.clone(), report));
            }
        }
        {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  usb-hid: {} iface={} on {}-{} ({})",
                dev.sysfs_name(),
                hi.number,
                self.bus_name,
                self.devpath,
                self.name
            );
        }
        Ok(dev)
    }
}

/// The report descriptor of a boot keyboard's report (HID 1.11, appendix B.1),
/// with every key code there is.
pub(super) const BOOT_KEYBOARD: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, // Keyboard, Application
    0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, // The modifiers
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, //
    0x75, 0x08, 0x95, 0x01, 0x81, 0x01, // A reserved byte
    0x05, 0x08, 0x19, 0x01, 0x29, 0x05, // Five LEDs
    0x75, 0x01, 0x95, 0x05, 0x91, 0x02, //
    0x75, 0x03, 0x95, 0x01, 0x91, 0x01, //
    0x05, 0x07, 0x19, 0x00, 0x29, 0xff, 0x26, 0xff, 0x00, // Six keys
    0x75, 0x08, 0x95, 0x06, 0x81, 0x00, 0xc0,
];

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
async fn send_output(dev: Arc<HidDevice>, mut report: Vec<u8>) {
    let id = report[0];
    let start = usize::from(id == 0);
    let _ = dev
        .transport()
        .request_output(id, &mut report[start..])
        .await;
}

/// Bind the HID interface at `offset` of `cfg` (the active
/// configuration) of a device on an xHCI controller, and claim it.
pub async fn bind_interface(
    xhci: &Xhci,
    usb: &Arc<UsbDev>,
    cfg: &[u8],
    offset: usize,
) -> Result<Arc<HidDevice>, RawError> {
    let hi = parse_interface(cfg, offset).ok_or(RawError::NotHid)?;
    if !crate::usb_authorization::interface_authorized(usb, hi.number) {
        return Err(RawError::Unauthorized);
    }
    let parent = Parent::of(xhci, usb, hi.number).ok_or(RawError::Transfer(UsbError::StaleSlot))?;
    let owner = Owner::Driver("usbhid");
    usb.claim(hi.number, owner.clone())
        .map_err(|_| RawError::Claimed)?;
    let r = parent.start(&hi).await;
    if r.is_err() {
        usb.release(hi.number, &owner);
    }
    r
}

/// Bind every HID interface of a device on an EHCI, OHCI or UHCI controller,
/// whose first configuration `cfg` is set. `devpath` is its port on the root
/// hub and the hub ports after it. Returns how many bound.
pub(crate) async fn bind_legacy(
    usb: &USBDevice,
    controller: narf_bus::BusAddr,
    descriptor: &[u8; 18],
    cfg: &[u8],
    devpath: &str,
    hub_port: Option<(u8, u8)>,
) -> usize {
    let offsets = hid_interface_offsets(cfg);
    if offsets.is_empty() {
        return 0;
    }
    let string = |index: u8| super::identity::fetch_string(usb, index);
    let manufacturer = string(descriptor[14]).await;
    let product = string(descriptor[15]).await;
    let serial = string(descriptor[16]).await;
    let parent = Parent {
        usb: usb.clone(),
        bcd_device: u16::from_le_bytes([descriptor[12], descriptor[13]]),
        name: name_of(
            manufacturer.as_deref(),
            product.as_deref(),
            (usb.vendor_id(), usb.product_id()),
        ),
        bus_name: bus_name(controller),
        devpath: String::from(devpath),
        uniq: serial.unwrap_or_default(),
        // These devices are not in sysfs.
        sysfs_parent: String::new(),
        hub_port,
    };
    let mut bound = 0;
    for offset in offsets {
        if let Some(hi) = parse_interface(cfg, offset) {
            if parent.start(&hi).await.is_ok() {
                bound += 1;
            }
        }
    }
    bound
}

/// Bind every HID interface of the active configuration that nobody
/// claimed. Returns how many bound.
pub async fn bind_unclaimed(xhci: &Xhci, usb: &Arc<UsbDev>) -> usize {
    let Some(cfg) = usb.active_config().map(|c| c.to_vec()) else {
        return 0;
    };
    let mut bound = 0;
    for offset in hid_interface_offsets(&cfg) {
        let number = cfg[offset + 2];
        if usb.owner(number).is_some() {
            continue;
        }
        if bind_interface(xhci, usb, &cfg, offset).await.is_ok() {
            bound += 1;
        }
    }
    bound
}

impl RawBinding {
    /// Hand every report that has arrived to the device, through `buf`. How
    /// many there were, and whether the endpoint failed.
    fn drain(&self, buf: &mut [u8; MAX_TRANSFER]) -> (usize, bool) {
        let dci = self.in_ep.dci();
        let window = &mut buf[..self.in_len as usize];
        let mut reports = 0;
        loop {
            match self.usb.poll_interrupt_in(dci, window) {
                Ok(Some(n)) => {
                    self.dev.report_in(&window[..n.min(window.len())]);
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
}

fn bindings_on(controller: u8) -> Vec<Arc<RawBinding>> {
    RAW.lock()
        .iter()
        .filter(|b| b.controller == controller)
        .cloned()
        .collect()
}

/// Whether `usb` has a boot keyboard that a HID driver is for.
pub(crate) fn has_boot_keyboard(usb: &UsbDev) -> bool {
    let id = Id {
        bus: narf_input::evdev::bus::USB,
        vendor: usb.vendor(),
        product: usb.product_id(),
    };
    let name = hid_name(usb);
    let details = quirks::Details {
        version: usb.bcd_device(),
        protocol: Some(super::HID_PROTOCOL_KBD),
        name: &name,
    };
    let keyboard = usb
        .configs
        .first()
        .is_some_and(|cfg| super::find_boot_keyboard(cfg).is_ok());
    keyboard && !quirks::ignored(id, &details)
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

/// The same for the EHCI, OHCI or UHCI controller `controller`, whose
/// supervisor calls it. An endpoint that failed is started again (`hid_reset`
/// with `HID_CLEAR_HALT`).
pub(crate) async fn pump_legacy(controller: u8) {
    let targets = bindings_on(controller);
    if targets.is_empty() {
        return;
    }
    for failed in drain_legacy(&targets) {
        let dci = failed.in_ep.dci();
        if failed.usb.endpoint_halted(dci) {
            let _ = failed.usb.clear_endpoint_halt(failed.in_ep.ep_addr).await;
        }
        let _ = failed.usb.arm_interrupt_in(dci, failed.in_len);
    }
}

fn unregister(gone: &[Arc<RawBinding>]) {
    for b in gone {
        hid_device::unregister(&b.dev);
    }
}

/// Unbind the interfaces of `(controller, slot)`.
pub fn detach(controller: u8, slot: u8) {
    unregister(&take(|b| b.controller == controller && b.slot == slot));
    unpublish(controller, slot);
}

/// Unbind interface `iface` alone (usbfs DISCONNECT,
/// `usb_driver_release_interface`), releasing its claim. Returns whether
/// one was bound. Its armed interrupt TRB stays posted until the caller
/// reprograms the endpoints.
pub fn unbind_interface(controller: u8, slot: u8, iface: u8) -> bool {
    let gone = take(|b| b.controller == controller && b.slot == slot && b.iface == iface);
    unregister(&gone);
    if gone.is_empty() {
        return false;
    }
    if let Some(usb) = crate::usbdev::find(controller, slot) {
        usb.release(iface, &Owner::Driver("usbhid"));
    }
    true
}

/// Unbind every interface on `controller` (controller recovery).
pub fn detach_all(controller: u8) {
    unregister(&take(|b| b.controller == controller));
    withdraw(|p| p.controller == controller);
}

/// Drain the endpoint of the binding behind `dev`, for a caller
/// that waits on its reports synchronously (the CTAPHID pipe).
pub fn pump_device(dev: &Arc<HidDevice>) -> usize {
    let target = RAW
        .lock()
        .iter()
        .find(|b| Arc::ptr_eq(&b.dev, dev))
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

static PUBLISHED: IrqSafeSpinLock<Vec<Published>> = IrqSafeSpinLock::new(Vec::new());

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
    let offset = hid_interface_offsets(&cfg)
        .into_iter()
        .find(|&o| cfg[o + 2] == iface)?;
    let hi = parse_interface(&cfg, offset)?;
    if hi.report_len == 0 || usize::from(hi.report_len) > hid_device::HID_MAX_DESCRIPTOR_SIZE {
        return None;
    }
    // The binder has just set this configuration; record it before the
    // claim so recording it again later keeps the claim.
    usb.set_config_value(config_value);
    let _ = usb.claim(iface, Owner::Driver("usbhid"));
    let parent = Parent::of(xhci, &usb, iface)?;
    let rdesc = parent.report_descriptor(&hi).await.ok()?;
    let transport = UsbHidTransport::new(
        parent.usb.clone(),
        iface,
        None,
        quirks::lookup(parent.id(), parent.bcd_device),
    );
    Some(RawHidHandle(hid_device::register(
        parent.hid_info(&hi, rdesc),
        Arc::new(transport),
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
