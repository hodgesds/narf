// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/debug/usb/devices`: Linux 7.4-rc6
//! `drivers/usb/core/devices.c` (`usb_device_read`), created 0444 in
//! `usb_debug_root` by `usb_debugfs_init`.
//!
//! Every bus in bus-number order, its root hub first and then the tree
//! below it depth-first in port order (`usb_device_dump`). Per device: the
//! `T:` topology line, the root hub's `B:` bandwidth line, `D:` / `P:` from
//! the device descriptor, the `S:` strings, then per configuration `C:`, its
//! `A:` interface associations and each altsetting's `I:` line followed by
//! its `E:` endpoints.
//!
//! Configurations are parsed from the raw descriptors NARF keeps
//! ([`UsbDev::configs`]) into what `usb_parse_configuration` stores:
//! interfaces in order of first appearance, altsettings in order, duplicate
//! altsettings and endpoints dropped, `bNumInterfaces` / `bNumEndpoints`
//! counted, and `usb_parse_endpoint`'s bInterval (with the device's
//! `LINEAR_*_INTR_BINTERVAL` quirks), low-speed bulk and maxpacket fix-ups
//! applied. The active configuration is [`UsbDev::config_value`], an
//! interface's current altsetting [`UsbDev::alt_setting`], and its driver
//! the interface's claim ([`UsbDev::owner`]: `usbfs` for a usbfs claim,
//! `(none)` unclaimed), as `USBDEVFS_GETDRIVER` reports it. A hub's `MxCh`
//! is its bound hub's port count (`hdev->maxchild`).
//!
//! `B:` is `0/800 us ( 0%)` with no interrupt or isochronous reservations
//! on every bus: NARF's buses are all xHCI, and xhci-hcd never calls
//! `usb_claim_bandwidth`, so Linux prints the same.
//!
//! LINUX-GAPs: `USB_QUIRK_ENDPOINT_IGNORE` drops no endpoint (NARF has no
//! `usb_endpoint_ignore` table, see [`crate::usb_quirks`]); a configuration
//! `usb_parse_configuration` rejects (bad type or length, which fails
//! enumeration on Linux) is left out of the device's record.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::usb_quirks::flags::{
    HONOR_BNUMINTERFACES, LINEAR_FRAME_INTR_BINTERVAL, LINEAR_UFRAME_INTR_BINTERVAL,
};
use crate::usbdev::{Owner, RootHub, UsbDev};
use crate::xhci::PortSpeed;

/// `usb_device_dump`'s per-device buffer end: two pages less 256 bytes.
const RECORD_END: usize = 2 * 4096 - 256;
/// `MAX_TOPO_LEVEL`.
const MAX_TOPO_LEVEL: u8 = 6;
const USB_MAXCONFIG: usize = 8;
const USB_MAXINTERFACES: usize = 32;
const USB_MAXIADS: usize = USB_MAXINTERFACES / 2;
const USB_MAXALTSETTING: u8 = 128;
const USB_MAXENDPOINTS: usize = 30;

const DT_CONFIG: u8 = 0x02;
const DT_INTERFACE: u8 = 0x04;
const DT_ENDPOINT: u8 = 0x05;
const DT_INTERFACE_ASSOCIATION: u8 = 0x0b;

const XFER_CONTROL: u8 = 0;
const XFER_ISOC: u8 = 1;
const XFER_BULK: u8 = 2;
const XFER_INT: u8 = 3;

/// `enum usb_device_speed`'s value, for its `>=` comparisons.
fn speed_rank(speed: PortSpeed) -> u8 {
    match speed {
        PortSpeed::Low => 1,
        PortSpeed::Full => 2,
        PortSpeed::High => 3,
        PortSpeed::Super => 5,
        PortSpeed::SuperPlus => 6,
    }
}

/// `class_decode` (`clas_info`, at most five characters).
pub fn class_decode(class: u8) -> &'static str {
    match class {
        0x00 => ">ifc",
        0x01 => "audio",
        0x02 => "comm.",
        0x03 => "HID",
        0x05 => "PID",
        0x06 => "still",
        0x07 => "print",
        0x08 => "stor.",
        0x09 => "hub",
        0x0a => "data",
        0x0b => "scard",
        0x0d => "c-sec",
        0x0e => "video",
        0x0f => "perhc",
        0x10 => "av",
        0x11 => "blbrd",
        0x12 => "bridg",
        0xe0 => "wlcon",
        0xef => "misc",
        0xfe => "app.",
        0xff => "vend.",
        _ => "unk.",
    }
}

/// `fls`: the 1-based index of the highest set bit, 0 for 0.
fn fls(x: u32) -> u8 {
    (32 - x.leading_zeros()) as u8
}

// ── usb_parse_configuration ─────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Endpoint {
    address: u8,
    attributes: u8,
    max_packet: u16,
    interval: u8,
}

impl Endpoint {
    fn xfer(&self) -> u8 {
        self.attributes & 3
    }
}

#[derive(Debug)]
struct AltSetting {
    number: u8,
    alternate: u8,
    class: u8,
    subclass: u8,
    protocol: u8,
    endpoints: Vec<Endpoint>,
}

/// `struct usb_interface_cache`.
#[derive(Debug)]
struct InterfaceCache {
    number: u8,
    max_alts: u8,
    alts: Vec<AltSetting>,
}

#[derive(Debug)]
struct Config {
    value: u8,
    attributes: u8,
    max_power: u8,
    /// `bFirstInterface`, `bInterfaceCount`, `bFunctionClass`,
    /// `bFunctionSubClass`, `bFunctionProtocol`.
    iads: Vec<[u8; 5]>,
    interfaces: Vec<InterfaceCache>,
}

/// `find_next_descriptor`: the offset of the next descriptor of type `a`
/// or `b` at or after `off`. `body` holds whole descriptors only.
fn next_descriptor(body: &[u8], mut off: usize, a: u8, b: u8) -> usize {
    while off < body.len() {
        let ty = body[off + 1];
        if ty == a || ty == b {
            break;
        }
        off += usize::from(body[off]);
    }
    off
}

/// `endpoint_is_duplicate`.
fn endpoint_is_duplicate(e1: &Endpoint, e2: &Endpoint) -> bool {
    e1.address == e2.address
        || ((e1.xfer() == XFER_CONTROL || e2.xfer() == XFER_CONTROL)
            && e1.address & 0x0f == e2.address & 0x0f)
}

/// `config_endpoint_is_duplicate`: the other interfaces' endpoints and those
/// of the altsetting being parsed.
fn config_endpoint_is_duplicate(
    interfaces: &[InterfaceCache],
    inum: u8,
    asnum: u8,
    ep: &Endpoint,
) -> bool {
    interfaces
        .iter()
        .flat_map(|c| c.alts.iter())
        .filter(|alt| !(alt.number == inum && alt.alternate != asnum))
        .flat_map(|alt| alt.endpoints.iter())
        .any(|e| endpoint_is_duplicate(e, ep))
}

/// `usb_parse_endpoint`'s fix-ups of an accepted endpoint.
fn fix_endpoint(ep: &mut Endpoint, speed: PortSpeed, quirks: u32) {
    let rank = speed_rank(speed);
    // Fix up bInterval values outside the legal range.
    let (mut lo, mut hi, mut n) = (0u8, 255u8, 0u8);
    if ep.xfer() == XFER_INT {
        lo = 1;
        if rank >= speed_rank(PortSpeed::High) {
            n = fls(u32::from(ep.interval) * 8);
            if n == 0 {
                n = 7;
            }
            hi = 16;
            if quirks & LINEAR_FRAME_INTR_BINTERVAL != 0 {
                n = (fls(u32::from(ep.interval)) + 3).clamp(lo, hi);
                lo = n;
                hi = n;
            }
            if quirks & LINEAR_UFRAME_INTR_BINTERVAL != 0 {
                n = fls(u32::from(ep.interval)).clamp(lo, hi);
                lo = n;
                hi = n;
            }
        } else {
            n = 10;
        }
    } else if ep.xfer() == XFER_ISOC {
        lo = 1;
        hi = 16;
        n = if speed == PortSpeed::High { 7 } else { 4 };
    }
    if ep.interval < lo || ep.interval > hi {
        ep.interval = n;
    }
    // Low-speed bulk endpoints become interrupt endpoints.
    if speed == PortSpeed::Low && ep.xfer() == XFER_BULK {
        ep.attributes = XFER_INT;
        ep.interval = 1;
        if ep.max_packet & 0x07ff > 8 {
            ep.max_packet = 8;
        }
    }
    // The highest legal maxpacket size for this endpoint.
    let mut maxp = ep.max_packet;
    let mut mult = 0u16;
    let maxes: [u16; 4] = match speed {
        PortSpeed::Low => [8, 0, 0, 8],
        PortSpeed::Full => [64, 1023, 64, 64],
        PortSpeed::High => {
            if ep.xfer() == XFER_INT || ep.xfer() == XFER_ISOC {
                mult = maxp & 0x1800;
                maxp &= !mult;
            }
            [64, 1024, 1024, 1024]
        }
        PortSpeed::Super | PortSpeed::SuperPlus => [512, 1024, 1024, 1024],
    };
    let max = maxes[usize::from(ep.xfer())];
    if maxp > max {
        ep.max_packet = mult | max;
    }
}

/// `usb_parse_endpoint` at `start`: returns the next endpoint or interface
/// descriptor's offset.
#[allow(clippy::too_many_arguments)]
fn parse_endpoint(
    body: &[u8],
    start: usize,
    interfaces: &mut [InterfaceCache],
    cache: usize,
    num_ep: usize,
    speed: PortSpeed,
    quirks: u32,
) -> usize {
    let len = usize::from(body[start]);
    let next = next_descriptor(body, start + len, DT_ENDPOINT, DT_INTERFACE);
    if len < 7 || body[start + 2] & 0x0f == 0 {
        return next;
    }
    let Some(alt) = interfaces[cache].alts.last() else {
        return next;
    };
    if alt.endpoints.len() >= num_ep {
        return next;
    }
    let (inum, asnum) = (alt.number, alt.alternate);
    let d = &body[start..start + 7];
    let mut ep = Endpoint {
        // Clear the reserved bits in bEndpointAddress.
        address: d[2] & 0x8f,
        attributes: d[3],
        max_packet: u16::from_le_bytes([d[4], d[5]]),
        interval: d[6],
    };
    if config_endpoint_is_duplicate(interfaces, inum, asnum, &ep) {
        return next;
    }
    fix_endpoint(&mut ep, speed, quirks);
    if let Some(alt) = interfaces[cache].alts.last_mut() {
        alt.endpoints.push(ep);
    }
    next
}

/// `usb_parse_interface` at `start`: returns the next interface
/// descriptor's offset (or the end).
fn parse_interface(
    body: &[u8],
    start: usize,
    interfaces: &mut [InterfaceCache],
    speed: PortSpeed,
    quirks: u32,
) -> usize {
    let len = usize::from(body[start]);
    let skip = |off| next_descriptor(body, off, DT_INTERFACE, DT_INTERFACE);
    if len < 9 {
        return skip(start + len);
    }
    let d = &body[start..start + 9];
    let Some(cache) = interfaces.iter().position(|c| c.number == d[2]) else {
        return skip(start + len);
    };
    let c = &mut interfaces[cache];
    if c.alts.len() >= usize::from(c.max_alts) || c.alts.iter().any(|a| a.alternate == d[3]) {
        return skip(start + len);
    }
    c.alts.push(AltSetting {
        number: d[2],
        alternate: d[3],
        class: d[5],
        subclass: d[6],
        protocol: d[7],
        endpoints: Vec::new(),
    });
    let num_ep = usize::from(d[4]).min(USB_MAXENDPOINTS);
    let mut off = next_descriptor(body, start + len, DT_ENDPOINT, DT_INTERFACE);
    while off < body.len() && body[off + 1] != DT_INTERFACE {
        off = parse_endpoint(body, off, interfaces, cache, num_ep, speed, quirks);
    }
    off
}

/// `usb_parse_configuration` of one raw configuration (its descriptor and
/// everything `wTotalLength` covers); `None` where Linux returns -EINVAL.
fn parse_config(raw: &[u8], speed: PortSpeed, quirks: u32) -> Option<Config> {
    let len = usize::from(*raw.first()?);
    if raw.len() < 9 || raw[1] != DT_CONFIG || len < 9 || len > raw.len() {
        return None;
    }
    let nintf_orig = usize::from(raw[4]);
    let rest = &raw[len..];
    // First pass: interface numbers, altsetting counts and associations,
    // up to the first malformed descriptor.
    let mut inums: Vec<(u8, u8)> = Vec::new();
    let mut iads = Vec::new();
    let mut off = 0;
    while rest.len() - off >= 2 {
        let dlen = usize::from(rest[off]);
        if dlen > rest.len() - off || dlen < 2 {
            break;
        }
        let d = &rest[off..off + dlen];
        if d[1] == DT_INTERFACE && dlen >= 9 {
            let honor = quirks & HONOR_BNUMINTERFACES != 0 && inums.len() >= nintf_orig;
            if !honor {
                if let Some(entry) = inums.iter_mut().find(|(n, _)| *n == d[2]) {
                    entry.1 = entry.1.saturating_add(1);
                } else if inums.len() < USB_MAXINTERFACES {
                    inums.push((d[2], 1));
                }
            }
        } else if d[1] == DT_INTERFACE_ASSOCIATION && dlen >= 8 && iads.len() < USB_MAXIADS {
            iads.push([d[2], d[3], d[4], d[5], d[6]]);
        }
        off += dlen;
    }
    let body = &rest[..off];
    let mut interfaces: Vec<InterfaceCache> = inums
        .iter()
        .map(|&(number, alts)| InterfaceCache {
            number,
            max_alts: alts.min(USB_MAXALTSETTING),
            alts: Vec::new(),
        })
        .collect();
    let mut off = next_descriptor(body, 0, DT_INTERFACE, DT_INTERFACE);
    while off < body.len() {
        off = parse_interface(body, off, &mut interfaces, speed, quirks);
    }
    Some(Config {
        value: raw[5],
        attributes: raw[7],
        max_power: raw[8],
        iads,
        interfaces,
    })
}

// ── usb_device_dump ─────────────────────────────────────────────────

/// What one device's record is made from.
pub(crate) struct Record<'a> {
    pub busnum: u8,
    pub level: u8,
    pub parent: u8,
    pub port: u8,
    pub count: u8,
    pub devnum: u8,
    pub speed: PortSpeed,
    pub maxchild: u8,
    /// The 18-byte device descriptor.
    pub descriptor: &'a [u8],
    pub configs: Vec<&'a [u8]>,
    pub manufacturer: Option<&'a str>,
    pub product: Option<&'a str>,
    pub serial: Option<&'a str>,
    pub quirks: u32,
    /// `bConfigurationValue` of the active configuration (0: none).
    pub active_config: u8,
    /// An interface of the active configuration: its current altsetting
    /// and its driver's name.
    pub interface: &'a dyn Fn(u8) -> (u8, &'static str),
}

/// `%.100s`, cut at a character boundary.
fn str100(s: &str) -> &str {
    let mut end = s.len().min(100);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// `usb_decode_interval`, in microseconds.
fn decode_interval(ep: &Endpoint, speed: PortSpeed) -> u32 {
    let high = speed_rank(speed) >= speed_rank(PortSpeed::High);
    let b = u32::from(ep.interval);
    let interval = match ep.xfer() {
        XFER_CONTROL if speed == PortSpeed::High => b,
        XFER_ISOC => 1u32 << b.saturating_sub(1).min(31),
        XFER_BULK if speed == PortSpeed::High && ep.address & 0x80 == 0 => b,
        XFER_INT if high => 1u32 << b.saturating_sub(1).min(31),
        XFER_INT => b,
        _ => 0,
    };
    interval * if high { 125 } else { 1000 }
}

/// `usb_dump_endpoint_descriptor`.
fn dump_endpoint(out: &mut String, speed: PortSpeed, ep: &Endpoint) {
    if out.len() > RECORD_END {
        return;
    }
    let mut dir = if ep.address & 0x80 != 0 { 'I' } else { 'O' };
    let bandwidth = if speed == PortSpeed::High {
        u32::from((ep.max_packet >> 11) & 3) + 1
    } else {
        1
    };
    let kind = match ep.xfer() {
        XFER_CONTROL => {
            dir = 'B';
            "Ctrl"
        }
        XFER_ISOC => "Isoc",
        XFER_BULK => "Bulk",
        _ => "Int.",
    };
    let mut interval = decode_interval(ep, speed);
    let unit = if interval % 1000 != 0 {
        'u'
    } else {
        interval /= 1000;
        'm'
    };
    let _ = writeln!(
        out,
        "E:  Ad={:02x}({dir}) Atr={:02x}({kind:<4}) MxPS={:4} Ivl={interval}{unit}s",
        ep.address,
        ep.attributes,
        u32::from(ep.max_packet & 0x07ff) * bandwidth,
    );
}

/// `usb_dump_config`.
fn dump_config(out: &mut String, r: &Record<'_>, raw: &[u8]) {
    if out.len() > RECORD_END {
        return;
    }
    let Some(cfg) = parse_config(raw, r.speed, r.quirks) else {
        return;
    };
    let active = r.active_config != 0 && cfg.value == r.active_config;
    let mul = if speed_rank(r.speed) >= speed_rank(PortSpeed::Super) {
        8
    } else {
        2
    };
    if out.len() <= RECORD_END {
        let _ = writeln!(
            out,
            "C:{} #Ifs={:2} Cfg#={:2} Atr={:02x} MxPwr={:3}mA",
            if active { '*' } else { ' ' },
            cfg.interfaces.len(),
            cfg.value,
            cfg.attributes,
            u32::from(cfg.max_power) * mul,
        );
    }
    for iad in &cfg.iads {
        if out.len() <= RECORD_END {
            let _ = writeln!(
                out,
                "A:  FirstIf#={:2} IfCount={:2} Cls={:02x}({:<5}) Sub={:02x} Prot={:02x}",
                iad[0],
                iad[1],
                iad[2],
                class_decode(iad[2]),
                iad[3],
                iad[4],
            );
        }
    }
    for intf in &cfg.interfaces {
        // usb_set_configuration's cur_altsetting: the numbered setting, or
        // the first when there is none.
        let (current, driver) = if active {
            let (alt, driver) = (r.interface)(intf.number);
            let index = intf.alts.iter().position(|a| a.alternate == alt);
            (Some(index.unwrap_or(0)), driver)
        } else {
            (None, "")
        };
        for (j, alt) in intf.alts.iter().enumerate() {
            if out.len() <= RECORD_END {
                let _ = writeln!(
                    out,
                    "I:{} If#={:2} Alt={:2} #EPs={:2} Cls={:02x}({:<5}) Sub={:02x} Prot={:02x} Driver={driver}",
                    if current == Some(j) { '*' } else { ' ' },
                    alt.number,
                    alt.alternate,
                    alt.endpoints.len(),
                    alt.class,
                    class_decode(alt.class),
                    alt.subclass,
                    alt.protocol,
                );
            }
            for ep in &alt.endpoints {
                dump_endpoint(out, r.speed, ep);
            }
        }
    }
}

/// One device's text (`usb_device_dump` less the recursion).
pub(crate) fn record(r: &Record<'_>) -> String {
    let mut out = String::new();
    let speed = match r.speed {
        PortSpeed::Low => "1.5",
        PortSpeed::Full => "12",
        PortSpeed::High => "480",
        PortSpeed::Super => "5000",
        PortSpeed::SuperPlus => "10000",
    };
    let _ = writeln!(
        out,
        "\nT:  Bus={:02} Lev={:02} Prnt={:02} Port={:02} Cnt={:02} Dev#={:3} Spd={speed:<4} MxCh={:2}",
        r.busnum, r.level, r.parent, r.port, r.count, r.devnum, r.maxchild,
    );
    if r.level == 0 {
        // Super/high speed reserves 80%; nothing is ever claimed on xHCI.
        let (allocated, max) = (0u32, 800u32);
        let _ = writeln!(
            out,
            "B:  Alloc={allocated:3}/{max:3} us ({:2}%), #Int={:3}, #Iso={:3}",
            (100 * allocated + max / 2) / max,
            0,
            0,
        );
    }
    let d = r.descriptor;
    let bcd_usb = u16::from_le_bytes([d[2], d[3]]);
    let bcd_device = u16::from_le_bytes([d[12], d[13]]);
    let ncfg = r.configs.len().min(USB_MAXCONFIG);
    if out.len() <= RECORD_END {
        let _ = writeln!(
            out,
            "D:  Ver={:2x}.{:02x} Cls={:02x}({:<5}) Sub={:02x} Prot={:02x} MxPS={:2} #Cfgs={:3}",
            bcd_usb >> 8,
            bcd_usb & 0xff,
            d[4],
            class_decode(d[4]),
            d[5],
            d[6],
            d[7],
            ncfg,
        );
    }
    if out.len() <= RECORD_END {
        let _ = writeln!(
            out,
            "P:  Vendor={:04x} ProdID={:04x} Rev={:2x}.{:02x}",
            u16::from_le_bytes([d[8], d[9]]),
            u16::from_le_bytes([d[10], d[11]]),
            bcd_device >> 8,
            bcd_device & 0xff,
        );
    }
    for (label, s) in [
        ("Manufacturer", r.manufacturer),
        ("Product", r.product),
        ("SerialNumber", r.serial),
    ] {
        if out.len() > RECORD_END {
            break;
        }
        if let Some(s) = s {
            let _ = writeln!(out, "S:  {label}={}", str100(s));
        }
    }
    for raw in r.configs.iter().take(ncfg) {
        dump_config(&mut out, r, raw);
    }
    if out.len() > RECORD_END {
        out.push_str("(truncated)\n");
    }
    out
}

/// A root hub's record (`usb_device_dump(bus->root_hub, bus, 0, 0, 0)`):
/// the descriptors and strings `hcd.c` gives it, and the hub driver on its
/// one interface. `serial` is the HCD's bus name.
pub(crate) fn root_hub_record(hub: &RootHub, serial: &str) -> String {
    let descriptors = crate::usbdev::root_hub_descriptors(hub);
    let manufacturer = alloc::format!("Linux {} xhci-hcd", crate::usb_sysfs::KERNEL_RELEASE);
    let interface = |n: u8| (0, if n == 0 { "hub" } else { "(none)" });
    record(&Record {
        busnum: hub.busnum,
        level: 0,
        parent: 0,
        port: 0,
        count: 0,
        devnum: 1,
        speed: if hub.usb3 {
            PortSpeed::Super
        } else {
            PortSpeed::High
        },
        maxchild: hub.ports,
        descriptor: &descriptors[..18],
        configs: alloc::vec![&descriptors[18..]],
        manufacturer: Some(&manufacturer),
        product: Some("xHCI Host Controller"),
        serial: Some(serial),
        quirks: 0,
        active_config: 1,
        interface: &interface,
    })
}

/// A device's record, `maxchild` its hub port count (0 for a non-hub).
pub(crate) fn device_record(
    dev: &UsbDev,
    level: u8,
    parent: u8,
    port: u8,
    count: u8,
    maxchild: u8,
) -> String {
    let interface = |n: u8| {
        let driver = match dev.owner(n) {
            Some(Owner::Driver(name)) => name,
            Some(Owner::File(_)) => "usbfs",
            None => "(none)",
        };
        (dev.alt_setting(n), driver)
    };
    record(&Record {
        busnum: dev.busnum,
        level,
        parent,
        port,
        count,
        devnum: dev.devnum,
        speed: dev.speed,
        maxchild,
        descriptor: &dev.descriptor,
        configs: dev.configs.iter().map(Vec::as_slice).collect(),
        manufacturer: dev.manufacturer.as_deref(),
        product: dev.product.as_deref(),
        serial: dev.serial.as_deref(),
        quirks: crate::usb_quirks::of_dev(dev),
        active_config: dev.config_value(),
        interface: &interface,
    })
}

/// `usb_device_dump`'s recursion below `dev` (port order, `Cnt` counting
/// the children found so far).
fn dump_tree(
    out: &mut String,
    devices: &[Arc<UsbDev>],
    dev: &UsbDev,
    level: u8,
    parent: u8,
    port: u8,
    count: u8,
) {
    if level > MAX_TOPO_LEVEL {
        return;
    }
    let maxchild = crate::attach::hub_num_ports(dev.controller, dev.slot).unwrap_or(0);
    out.push_str(&device_record(dev, level, parent, port, count, maxchild));
    let mut children: Vec<(u8, &Arc<UsbDev>)> = devices
        .iter()
        .filter(|d| d.controller == dev.controller && d.parent_slot == Some(dev.slot))
        .filter_map(|d| Some((d.hub_port()?.1, d)))
        .collect();
    children.sort_by_key(|&(port, _)| port);
    for (cnt, (port, child)) in children.into_iter().enumerate() {
        dump_tree(
            out,
            devices,
            child,
            level + 1,
            dev.devnum,
            port.saturating_sub(1),
            cnt as u8 + 1,
        );
    }
}

/// The whole file (`usb_device_read`): every bus's root hub and its tree.
pub fn devices_text() -> String {
    let devices = crate::usbdev::all();
    let controllers = crate::xhci::controllers();
    let mut hubs = crate::usbdev::root_hubs();
    hubs.sort_by_key(|h| h.busnum);
    let mut out = String::new();
    for hub in &hubs {
        let serial = controllers
            .iter()
            .find(|c| c.id() == hub.controller)
            .map_or_else(
                || String::from("narf"),
                |c| crate::hid::raw::pci_slot_name(c),
            );
        out.push_str(&root_hub_record(hub, &serial));
        // Children of the root hub: their devpath's first element is the
        // root-hub port.
        let mut children: Vec<(u8, &Arc<UsbDev>)> = devices
            .iter()
            .filter(|d| d.busnum == hub.busnum && d.parent_slot.is_none())
            .filter_map(|d| Some((d.devpath.split('.').next()?.parse::<u8>().ok()?, d)))
            .collect();
        children.sort_by_key(|&(port, _)| port);
        for (cnt, (port, child)) in children.into_iter().enumerate() {
            dump_tree(
                &mut out,
                &devices,
                child,
                1,
                1,
                port.saturating_sub(1),
                cnt as u8 + 1,
            );
        }
    }
    out
}

/// Create `usb/devices` (`usb_debugfs_init`).
pub fn init() {
    if let Some(usb) = narf_filesystem::debugfs::DebugDir::root().dir("usb") {
        usb.ensure_file("devices", || {
            narf_filesystem::debugfs::DebugFile::show(0o444, |out| {
                out.push_str(&devices_text());
                Ok(())
            })
        });
    }
}

#[cfg(feature = "kernel-test")]
#[path = "usb_devices_debugfs_tests.rs"]
mod tests;
