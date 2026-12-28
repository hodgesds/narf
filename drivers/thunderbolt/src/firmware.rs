// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Platform-wide native USB4 ownership, following Linux drivers/acpi/bus.c.
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use narf_aml::Value;
use narf_bus::device_link::{device_link_add, DL_FLAG_STATELESS};
use narf_bus::BusDevice;
use narf_lib::sync::IrqSafeSpinLock;

/// USB4 `_OSC` control bits, in capabilities DWORD 2 of the USB4
/// `_OSC` handshake (ACPI specification, USB4 `_OSC`): bit 0 is USB3
/// tunnelling, bit 1 DisplayPort tunnelling, bit 2 PCIe tunnelling,
/// bit 3 XDomain connections. The CM proceeds per-protocol on the
/// bits firmware actually grants; a protocol whose bit comes back
/// clear is never programmed, and the shortfall stays visible in the
/// returned mask rather than being assumed away.
pub(crate) const CONTROL_USB3: u32 = 1 << 0;
pub(crate) const CONTROL_DP: u32 = 1 << 1;
pub(crate) const CONTROL_PCIE: u32 = 1 << 2;
pub(crate) const CONTROL_XDOMAIN: u32 = 1 << 3;

/// What this CM requests from firmware: USB3, DisplayPort and PCIe
/// tunnelling, plus XDomain connections (bit 3, requested since
/// the XDomain engine landed; the grant still decides — the engine
/// stays inert on domains where the bit comes back clear).
pub(crate) const CONTROL_REQUEST: u32 = CONTROL_USB3 | CONTROL_DP | CONTROL_PCIE | CONTROL_XDOMAIN;

/// The host interfaces of the native domains, until [`add_links_once`] has
/// linked the tunneled ports to them.
static HOSTS: IrqSafeSpinLock<Vec<BusDevice>> = IrqSafeSpinLock::new(Vec::new());

pub(crate) fn retain_host(nhi: BusDevice) {
    HOSTS.lock().push(nhi);
}

/// `tb_acpi_add_links`: a root or downstream port that carries tunneled PCIe
/// names its host interface in `_DSD`. The link has the port, and all below
/// it, sleep before that controller and wake after it. The first system sleep
/// makes the links: the namespace and the ports are there by then.
pub(crate) fn add_links_once() {
    use narf_power::pci_sysfs_acpi::companion;
    // PCI-to-PCI bridge.
    const BRIDGE: u32 = 0x0604;
    let hosts = core::mem::take(&mut *HOSTS.lock());
    let hosts: Vec<_> = hosts
        .into_iter()
        .filter_map(|nhi| Some((companion(&nhi)?, nhi)))
        .collect();
    if hosts.is_empty() {
        return;
    }
    for port in narf_bus::registry::devices() {
        if port.id.class >> 8 != BRIDGE {
            continue;
        }
        let Some(path) = companion(&port) else {
            continue;
        };
        let dsd = alloc::format!("{path}._DSD");
        let Ok(dsd) = narf_aml::eval::evaluate_object_with_references(&dsd, &[]) else {
            continue;
        };
        let Some(named) = host_interface(&dsd) else {
            continue;
        };
        for (host, nhi) in &hosts {
            if refers_to(&path, &named, host) {
                let _ = device_link_add(port.addr, nhi.addr, DL_FLAG_STATELESS);
            }
        }
    }
}

/// The reference of `usb4-host-interface`, as the firmware wrote it.
fn host_interface(dsd: &Value) -> Option<String> {
    let properties = narf_aml::serial_bus::dsd_device_properties(dsd);
    let (_, value) = properties
        .into_iter()
        .find(|(name, _)| name == "usb4-host-interface")?;
    let reference = match value {
        Value::Package(items) => items.first().cloned()?,
        value => value,
    };
    match reference {
        Value::String(name) => Some(name.to_string()),
        _ => None,
    }
}

/// Whether `name`, seen from the device `scope`, is the node `host`.
fn refers_to(scope: &str, name: &str, host: &str) -> bool {
    if name.starts_with('\\') {
        return name == host;
    }
    // The name search goes up to the root: `host` is `name` in one of the
    // scopes around the port.
    host.strip_suffix(name).is_some_and(|parent| {
        let parent = parent.strip_suffix('.').unwrap_or(parent);
        parent == "\\"
            || scope
                .strip_prefix(parent)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    })
}

fn handshake(uuid: [u8; 16], caps: &[u32]) -> Option<Vec<u32>> {
    let mut input = caps.to_vec();
    for query in [true, false] {
        input[0] = u32::from(query);
        let bytes: Vec<u8> = input.iter().flat_map(|v| v.to_le_bytes()).collect();
        let value = narf_aml::eval::evaluate_method(
            "\\_SB._OSC",
            &[
                Value::Buffer(narf_aml::shared_bytes(&uuid)),
                Value::Integer(1),
                Value::Integer(caps.len() as u64),
                Value::Buffer(narf_aml::shared_bytes(&bytes)),
            ],
        )
        .ok()?;
        let Value::Buffer(bytes) = value else {
            return None;
        };
        if bytes.len() != caps.len() * 4 {
            return None;
        }
        let output: Vec<u32> = bytes
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        if output[0] & 0x0e != 0 || (!query && output[0] & 0x10 != 0) {
            return None;
        }
        for i in 1..input.len() {
            input[i] &= output[i];
        }
    }
    Some(input)
}
pub(crate) fn native_control() -> Option<u32> {
    let platform = handshake(
        [
            0x6e, 0xb0, 0x11, 0x08, 0x27, 0x4a, 0xf9, 0x44, 0x8d, 0x60, 0x3c, 0xbb, 0xc2, 0x2e,
            0x7b, 0x48,
        ],
        &[0, 1 << 18],
    )?;
    if platform[1] & (1 << 18) == 0 {
        return None;
    }
    // This CM manages display, USB3 and PCIe tunnelling and
    // XDomain connections. The handshake ANDs the request with the
    // firmware reply, so the returned mask is exactly the granted
    // subset of CONTROL_REQUEST — callers gate each protocol on its
    // own bit.
    let usb = handshake(
        [
            0x3a, 0xd1, 0xa0, 0x23, 0xab, 0x26, 0x6c, 0x48, 0x9c, 0x5f, 0x0f, 0xfa, 0x52, 0x5a,
            0x57, 0x5a,
        ],
        &[0, 0, CONTROL_REQUEST],
    )?;
    (usb[2] != 0).then_some(usb[2])
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::{host_interface, refers_to};
    use narf_aml::serial_bus::DEVICE_PROPERTIES_UUID;
    use narf_aml::{shared_bytes, shared_vec_of, SharedString, Value};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `tb_acpi_add_link`: the port's `_DSD` names its host interface.
    fn usb4_tunneled_port_names_its_host() -> TestResult {
        let text = |s: &str| Value::String(SharedString::from(s));
        let dsd = |key: &str| {
            let property = Value::Package(shared_vec_of([text(key), text("\\_SB.PCI0.NHI0")]));
            let properties = Value::Package(shared_vec_of([property]));
            let uuid = Value::Buffer(shared_bytes(&DEVICE_PROPERTIES_UUID));
            Value::Package(shared_vec_of([uuid, properties]))
        };
        if host_interface(&dsd("usb4-host-interface")).as_deref() != Some("\\_SB.PCI0.NHI0")
            || host_interface(&dsd("usb4-port-number")).is_some()
        {
            return TestResult::Fail("the host interface of a tunneled port was not read");
        }
        let port = "\\_SB.PCI0.GP11";
        if !refers_to(port, "\\_SB.PCI0.NHI0", "\\_SB.PCI0.NHI0")
            || !refers_to(port, "NHI0", "\\_SB.PCI0.NHI0")
            || !refers_to(port, "PCI0.NHI0", "\\_SB.PCI0.NHI0")
            || refers_to(port, "NHI0", "\\_SB.PCI0.GP19.NHI0")
            || refers_to(port, "\\_SB.PCI0.NHI1", "\\_SB.PCI0.NHI0")
        {
            return TestResult::Fail("a tunneled port was linked to the wrong host interface");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/firmware",
        usb4_tunneled_port_names_its_host
    );
}
