// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/bus/thunderbolt` ABI model: device naming and the attribute
//! sets Linux publishes for domains, device routers and retimers.
//!
//! Linux reference: `Documentation/ABI/testing/sysfs-bus-thunderbolt`
//! (attribute names and semantics) and
//! `Documentation/admin-guide/thunderbolt.rst` (worked example:
//! `/sys/bus/thunderbolt/devices/0-1/{authorized,device,device_name,
//! vendor,vendor_name,unique_id}` with `device` rendering `0x8004`
//! and `vendor` rendering `0x1`). Retimer devices are named
//! `<router>:<usb4 port>.<index>` (e.g. `0-0:1.1`) and carry
//! `vendor`, `device`, `nvm_version`, `nvm_authenticate`.
//!
//! NARF has no thunderbolt sysfs surface at all today, which is also
//! why the retimer firmware-update orchestration has no userspace
//! image-supply path (spec §8). This module is the pure model —
//! naming, attribute sets, visibility rules and value rendering
//! from snapshot data — with fixture tests. Publishing it through
//! the filesystem crate (bus registration, live attribute reads,
//! write handling into the CM) is the follow-on wiring slice; until
//! then nothing here is reachable from userspace and no behaviour
//! changes.
//!
//! Value formats are rendered only where the ABI documents them
//! (hex vendor/device, `%x.%x` nvm_version, 0/1 flags, the security
//! level string). Attributes whose exact rendering this crate has
//! no source data for yet (link speeds, names from DROM) are
//! carried as caller-supplied strings or omitted when unknown —
//! never fabricated.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Whether userspace may write an attribute, per the Linux ABI
/// (numeric modes are the filesystem layer's to assign).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

/// One sysfs attribute: name, access, and its rendered contents
/// (including the trailing newline Linux sysfs reads produce).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attr {
    pub name: &'static str,
    pub access: Access,
    pub value: String,
}

fn attr(name: &'static str, access: Access, value: String) -> Attr {
    Attr {
        name,
        access,
        value,
    }
}

fn flag(value: bool) -> String {
    if value {
        String::from("1\n")
    } else {
        String::from("0\n")
    }
}

/// Domain device name: `domain<N>` under
/// `/sys/bus/thunderbolt/devices/`.
pub fn domain_name(domain: u32) -> String {
    format!("domain{domain}")
}

/// Device router name: `<domain>-<route>`, where the route is the
/// dotted hop bytes of the route string. The host router (route 0)
/// is `<domain>-0`; a device on host port 1 is `0-1`; a device
/// behind it on its port 2 is `0-1.2`. Route bytes are taken from
/// the low byte up, matching `cm::compose_downstream` packing, and
/// trailing zero bytes end the route.
pub fn device_name(domain: u32, route: u64) -> String {
    if route == 0 {
        return format!("{domain}-0");
    }
    let mut name = format!("{domain}-");
    let mut first = true;
    for depth in 0..8 {
        let hop = (route >> (depth * 8)) & 0xff;
        if hop == 0 {
            break;
        }
        if !first {
            name.push('.');
        }
        first = false;
        name.push_str(&format!("{hop}"));
    }
    name
}

/// Retimer device name: `<router>:<usb4 port>.<index>`, index
/// one-based as assigned by retimer enumeration. On-board retimer
/// on host port 1 of domain 0 is `0-0:1.1`.
pub fn retimer_name(domain: u32, route: u64, port: u8, index: u8) -> String {
    format!("{}:{port}.{index}", device_name(domain, route))
}

/// Domain attributes (`domainX/…`): `security`, `boot_acl`,
/// `deauthorization`, `iommu_dma_protection`. The security string
/// and boot_acl rendering come from the security policy model;
/// this layer only places them.
pub fn domain_attrs(
    security: &str,
    boot_acl: &str,
    deauthorization: bool,
    iommu_dma_protection: bool,
) -> Vec<Attr> {
    alloc::vec![
        attr("security", Access::ReadOnly, format!("{security}\n"),),
        attr("boot_acl", Access::ReadWrite, format!("{boot_acl}\n")),
        attr("deauthorization", Access::ReadOnly, flag(deauthorization)),
        attr(
            "iommu_dma_protection",
            Access::ReadOnly,
            flag(iommu_dma_protection),
        ),
    ]
}

/// Snapshot data for one device router's attributes. Optional
/// fields are omitted from the attribute set when unknown, as
/// Linux omits attributes a device does not support (e.g. `key`
/// only for secure-connect devices).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceAttrs {
    /// Router vendor id (`vendor`, rendered `0x%x`).
    pub vendor: u16,
    /// Router device id (`device`, rendered `0x%x`).
    pub device: u16,
    /// DROM vendor name, when a DROM has been parsed.
    pub vendor_name: Option<String>,
    /// DROM device name, when a DROM has been parsed.
    pub device_name: Option<String>,
    /// `unique_id` string (hardware UUID or DROM UID).
    pub unique_id: Option<String>,
    /// Thunderbolt generation (4 for USB4); omitted when unknown.
    pub generation: Option<u32>,
    /// Authorization state; `None` hides `authorized` entirely,
    /// as Linux does when the domain level never admits PCIe
    /// (`dponly`/`nopcie`).
    pub authorized: Option<bool>,
    /// Whether the device supports secure connect (shows `key`).
    pub secure_connect: bool,
    /// `boot`: authorized automatically on boot.
    pub boot: bool,
    /// NVM version `(major, minor)`, rendered `%x.%x`.
    pub nvm_version: Option<(u32, u32)>,
    /// Link speeds/lanes as pre-rendered strings, when the scan
    /// publishes them.
    pub rx_speed: Option<String>,
    pub rx_lanes: Option<u32>,
    pub tx_speed: Option<String>,
    pub tx_lanes: Option<u32>,
}

/// Device router attributes, in Linux ABI order.
pub fn device_attrs(input: &DeviceAttrs) -> Vec<Attr> {
    let mut attrs = Vec::new();
    if let Some(authorized) = input.authorized {
        attrs.push(attr("authorized", Access::ReadWrite, flag(authorized)));
    }
    attrs.push(attr("boot", Access::ReadOnly, flag(input.boot)));
    attrs.push(attr(
        "device",
        Access::ReadOnly,
        format!("0x{:x}\n", input.device),
    ));
    if let Some(name) = &input.device_name {
        attrs.push(attr("device_name", Access::ReadOnly, format!("{name}\n")));
    }
    if let Some(generation) = input.generation {
        attrs.push(attr(
            "generation",
            Access::ReadOnly,
            format!("{generation}\n"),
        ));
    }
    if input.secure_connect {
        // Write-only in spirit (a staged key is never read back);
        // rendered empty until the filesystem layer owns staging.
        attrs.push(attr("key", Access::ReadWrite, String::from("\n")));
    }
    if let Some((major, minor)) = input.nvm_version {
        attrs.push(attr(
            "nvm_version",
            Access::ReadOnly,
            format!("{major:x}.{minor:x}\n"),
        ));
    }
    if let Some(speed) = &input.rx_speed {
        attrs.push(attr("rx_speed", Access::ReadOnly, format!("{speed}\n")));
    }
    if let Some(lanes) = input.rx_lanes {
        attrs.push(attr("rx_lanes", Access::ReadOnly, format!("{lanes}\n")));
    }
    if let Some(speed) = &input.tx_speed {
        attrs.push(attr("tx_speed", Access::ReadOnly, format!("{speed}\n")));
    }
    if let Some(lanes) = input.tx_lanes {
        attrs.push(attr("tx_lanes", Access::ReadOnly, format!("{lanes}\n")));
    }
    if let Some(id) = &input.unique_id {
        attrs.push(attr("unique_id", Access::ReadOnly, format!("{id}\n")));
    }
    attrs.push(attr(
        "vendor",
        Access::ReadOnly,
        format!("0x{:x}\n", input.vendor),
    ));
    if let Some(name) = &input.vendor_name {
        attrs.push(attr("vendor_name", Access::ReadOnly, format!("{name}\n")));
    }
    attrs
}

/// Retimer attributes: `vendor`, `device`, `nvm_version`,
/// `nvm_authenticate`. Vendor/product ids are the sideband
/// register contents enumeration already publishes.
pub fn retimer_attrs(
    vendor_id: u32,
    product_id: u32,
    nvm_version: Option<(u32, u32)>,
    auth_status: Option<u32>,
) -> Vec<Attr> {
    let mut attrs = alloc::vec![
        attr("vendor", Access::ReadOnly, format!("0x{vendor_id:x}\n")),
        attr("device", Access::ReadOnly, format!("0x{product_id:x}\n")),
    ];
    if let Some((major, minor)) = nvm_version {
        attrs.push(attr(
            "nvm_version",
            Access::ReadOnly,
            format!("{major:x}.{minor:x}\n"),
        ));
    }
    // Reading nvm_authenticate holds the status of the last
    // authentication operation; unknown renders 0 (no error).
    attrs.push(attr(
        "nvm_authenticate",
        Access::ReadWrite,
        format!("{}\n", auth_status.unwrap_or(0)),
    ));
    attrs
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn find<'a>(attrs: &'a [Attr], name: &str) -> Option<&'a Attr> {
        attrs.iter().find(|a| a.name == name)
    }

    fn tb_sysfs_device_naming_matches_linux() -> TestResult {
        // Host router, direct device, daisy-chained device, and an
        // on-board retimer — the names bolt and udev match on.
        if domain_name(0) != "domain0"
            || device_name(0, 0) != "0-0"
            || device_name(0, 1) != "0-1"
            || device_name(0, 0x0201) != "0-1.2"
            || device_name(1, 3) != "1-3"
            || retimer_name(0, 0, 1, 1) != "0-0:1.1"
            || retimer_name(0, 1, 2, 3) != "0-1:2.3"
        {
            return TestResult::Fail("tb: sysfs device naming mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/sysfs",
        tb_sysfs_device_naming_matches_linux
    );

    fn tb_sysfs_domain_attrs_render_linux_abi() -> TestResult {
        let attrs = domain_attrs("user", "uuid-a,,", true, true);
        let get = |n: &str| find(&attrs, n).map(|a| a.value.as_str());
        if get("security") != Some("user\n")
            || get("boot_acl") != Some("uuid-a,,\n")
            || get("deauthorization") != Some("1\n")
            || get("iommu_dma_protection") != Some("1\n")
            || find(&attrs, "security").map(|a| a.access) != Some(Access::ReadOnly)
            || find(&attrs, "boot_acl").map(|a| a.access) != Some(Access::ReadWrite)
        {
            return TestResult::Fail("tb: domain attrs mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/sysfs",
        tb_sysfs_domain_attrs_render_linux_abi
    );

    fn tb_sysfs_device_attrs_visibility_and_formats() -> TestResult {
        // The admin-guide worked example values: vendor 0x1,
        // device 0x8004, authorized 0.
        let input = DeviceAttrs {
            vendor: 0x0001,
            device: 0x8004,
            vendor_name: Some(String::from("Apple, Inc.")),
            device_name: Some(String::from("Thunderbolt to FireWire Adapter")),
            unique_id: Some(String::from("e0376f00-0300-0100-ffff-ffffffffffff")),
            generation: Some(4),
            authorized: Some(false),
            secure_connect: false,
            boot: false,
            nvm_version: Some((0x2a, 0x1)),
            rx_speed: None,
            rx_lanes: Some(2),
            tx_speed: None,
            tx_lanes: Some(2),
        };
        let attrs = device_attrs(&input);
        let get = |n: &str| find(&attrs, n).map(|a| a.value.as_str());
        if get("vendor") != Some("0x1\n")
            || get("device") != Some("0x8004\n")
            || get("authorized") != Some("0\n")
            || get("boot") != Some("0\n")
            || get("generation") != Some("4\n")
            || get("nvm_version") != Some("2a.1\n")
            || get("rx_lanes") != Some("2\n")
            || get("vendor_name") != Some("Apple, Inc.\n")
            || find(&attrs, "key").is_some()
            || find(&attrs, "rx_speed").is_some()
        {
            return TestResult::Fail("tb: device attrs mismatch");
        }
        // dponly/nopcie domains hide authorized; secure-connect
        // devices gain key.
        let hidden = DeviceAttrs {
            authorized: None,
            secure_connect: true,
            ..input
        };
        let attrs = device_attrs(&hidden);
        if find(&attrs, "authorized").is_some() || find(&attrs, "key").is_none() {
            return TestResult::Fail("tb: authorized/key visibility wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/sysfs",
        tb_sysfs_device_attrs_visibility_and_formats
    );

    fn tb_sysfs_retimer_attrs_render() -> TestResult {
        let attrs = retimer_attrs(0x8086, 0x15ee, Some((1, 0x2c)), None);
        let get = |n: &str| find(&attrs, n).map(|a| a.value.as_str());
        if get("vendor") != Some("0x8086\n")
            || get("device") != Some("0x15ee\n")
            || get("nvm_version") != Some("1.2c\n")
            || get("nvm_authenticate") != Some("0\n")
            || find(&attrs, "nvm_authenticate").map(|a| a.access) != Some(Access::ReadWrite)
        {
            return TestResult::Fail("tb: retimer attrs mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/thunderbolt/sysfs", tb_sysfs_retimer_attrs_render);
}
