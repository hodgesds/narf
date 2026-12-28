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
//! This module is the pure model — naming, attribute sets,
//! visibility rules and value rendering from snapshot data — plus
//! the filesystem publication below (`publish_domain`): domain and
//! device-router directories under `/sys/bus/thunderbolt/devices/`
//! with a live `security` read and a writable `authorized` wired
//! to the security model's authorize/deauthorize paths, so a PCIe
//! tunnel held by the software-CM `user` level (#3849) can be
//! approved from userspace (bolt/udev) instead of waiting forever.
//! `iommu_dma_protection` publishes the honest current state
//! (0: no IOMMU enforcement is wired for Thunderbolt PCIe
//! tunnels yet); `nvm_version` publishes from the scan's NVM
//! reads when they answered. Attributes with no source data
//! (`tb_nvm` writes) are omitted, never fabricated; they are
//! the ranked remainder on tracker #3749.
//! `boot_acl` and `key` staging are published against the live
//! security-model state; the secure-connect challenge itself is
//! still unimplemented and `authorized=1/2` with a staged key
//! refuses honestly.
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
use narf_lib::tcb_arena::TcbArc;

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

/// Link attributes for a device router from its upstream
/// lane adapter's trained generation/width (the scan's
/// `link_generation`/`link_width`, LANE_ADP_CS_1): the
/// per-lane speed string Linux renders in `rx_speed`/
/// `tx_speed` ("20.0 Gb/s") and the `rx_lanes`/`tx_lanes`
/// counts. Width is `enum tb_link_width` (SINGLE=1, DUAL=2,
/// ASYM_TX=4, ASYM_RX=8); asymmetric widths train three
/// lanes in the favoured direction and one in the other.
/// `None` when generation or width is unknown — the attrs
/// are omitted, never fabricated.
pub fn link_attrs(generation: u32, width: u32) -> Option<(&'static str, u32, u32)> {
    let speed = match generation {
        2 => "10.0 Gb/s",
        3 => "20.0 Gb/s",
        4 => "40.0 Gb/s",
        _ => return None,
    };
    let (rx_lanes, tx_lanes) = match width {
        1 => (1, 1),
        2 => (2, 2),
        4 => (1, 3),
        8 => (3, 1),
        _ => return None,
    };
    Some((speed, rx_lanes, tx_lanes))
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

// ── Filesystem publication ──────────────────────────────────────
//
// Linux: `tb_domain_add` / `tb_switch_add` (drivers/thunderbolt/
// domain.c, switch.c) register domain and switch devices on the
// thunderbolt bus; userspace reads `domainX/security` and writes
// `<domain>-<route>/authorized` (bolt, udev rules). NARF publishes
// the directories directly under `/sys/bus/thunderbolt/devices/`
// (the path bolt matches on); parenting them under the NHI PCI
// function with bus symlinks, uevents and `tb_nvm` writes are
// the remainder (#3749); DROM identity attrs publish
// when `Router::identity` is present (`drom::parse`), and the DROM
// read transport that fills it is the remaining piece.
//
// `publish_domain` is called by the CM loop after every reconcile
// pass with the live topology snapshot: it is idempotent, adds
// routers that appeared and withdraws ones that left, so the
// `authorized` write always names a router the CM currently sees.
// The write itself only flips the security-model state; the next
// reconcile pass (<= the CM's 1 s poll cadence, or the next
// hotplug event) programs or tears down the PCIe tunnel, exactly
// as `security::authorize_device` documents.

use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_attr, kobject_add_writable_attr,
    kobject_remove_attr, Kobject,
};
use narf_lib::sync::IrqSafeSpinLock;

use super::security::{self, AuthorizeWrite};
use super::topology::Domain;

/// Names currently published per domain, so a router that leaves
/// the topology is withdrawn instead of lingering as a stale
/// `authorized` target at a route a replacement may reuse.
static PUBLISHED: IrqSafeSpinLock<Vec<(u32, Vec<String>)>> = IrqSafeSpinLock::new(Vec::new());

fn devices_dir() -> TcbArc<Kobject> {
    let root = get_root();
    let bus = get_or_create_child(&root, "bus");
    let tb = get_or_create_child(&bus, "thunderbolt");
    get_or_create_child(&tb, "devices")
}

fn const_attr(node: &Kobject, name: &'static str, value: String) {
    kobject_add_attr(node, name, move || value.clone());
}

/// Remove a published directory. An open file or directory keeps its
/// node, so the attributes that act on the route are removed first: they
/// must not reach the device that is at the route next.
fn withdraw(devices: &Kobject, name: &str) {
    if let Some(node) = devices.get_child(name) {
        kobject_remove_attr(&node, "authorized");
        kobject_remove_attr(&node, "key");
    }
    devices.remove_child(name);
}

/// Publish (or refresh) domain `domain`'s sysfs directories from
/// the CM's live snapshot.
pub fn publish_domain(domain: &Domain) {
    let devices = devices_dir();
    let id = domain.id;
    let mut names: Vec<String> = Vec::new();

    let dname = domain_name(id);
    let dnode = get_or_create_child(&devices, &dname);
    names.push(dname);
    kobject_add_attr(&dnode, "security", move || {
        format!("{}\n", security::security_level(id).as_str())
    });
    // The software CM supports deauthorization: writing
    // `authorized=0` tears the PCIe tunnel down on the next
    // reconcile pass (security::deauthorize_device).
    const_attr(&dnode, "deauthorization", String::from("1\n"));
    // No IOMMU DMA protection is enforced for Thunderbolt PCIe
    // tunnels yet; publish 0 rather than claiming protection
    // the CM does not provide (Linux derives this from
    // firmware/IOMMU state at domain add).
    const_attr(&dnode, "iommu_dma_protection", String::from("0\n"));
    // `boot_acl`: full-list read/write against live state.
    kobject_add_writable_attr(
        &dnode,
        "boot_acl",
        move || format!("{}\n", security::boot_acl(id).render()),
        move |data: &[u8]| {
            let text =
                core::str::from_utf8(data).map_err(|_| narf_filesystem::FsError::InvalidData)?;
            if security::write_boot_acl(id, text) {
                Ok(())
            } else {
                Err(narf_filesystem::FsError::InvalidData)
            }
        },
    );

    let level = security::security_level(id);
    for router in &domain.routers {
        let name = device_name(id, router.route);
        let node = get_or_create_child(&devices, &name);
        names.push(name);
        const_attr(&node, "vendor", format!("0x{:x}\n", router.vendor));
        const_attr(&node, "device", format!("0x{:x}\n", router.device));
        if let Some(generation) = router.generation() {
            const_attr(&node, "generation", format!("{generation}\n"));
        }
        // Link speed/lanes from the upstream lane adapter's
        // trained state; host router and unknown link state
        // publish nothing.
        if router.route != 0 {
            if let Some((speed, rx_lanes, tx_lanes)) = router
                .ports
                .iter()
                .find(|port| port.number == router.upstream)
                .and_then(|port| link_attrs(port.link_generation, port.link_width))
            {
                const_attr(&node, "rx_speed", format!("{speed}\n"));
                const_attr(&node, "rx_lanes", format!("{rx_lanes}\n"));
                const_attr(&node, "tx_speed", format!("{speed}\n"));
                const_attr(&node, "tx_lanes", format!("{tx_lanes}\n"));
            }
        }
        if let Some((major, minor)) = router.nvm_version {
            const_attr(&node, "nvm_version", format!("{major:x}.{minor:x}\n"));
        }
        // DROM identity attrs, published only when a DROM has
        // actually been parsed for this router (drom::parse);
        // omitted, never fabricated, otherwise.
        if let Some(identity) = &router.identity {
            if let Some(name) = &identity.vendor_name {
                const_attr(&node, "vendor_name", format!("{name}\n"));
            }
            if let Some(name) = &identity.device_name {
                const_attr(&node, "device_name", format!("{name}\n"));
            }
            if let Some(unique_id) = identity.unique_id() {
                const_attr(&node, "unique_id", format!("{unique_id}\n"));
            }
        }
        let route = router.route;
        kobject_add_attr(&node, "boot", move || {
            format!("{}\n", security::device_auth(id, route).boot_str())
        });
        // A DROM-identified router listed in boot_acl is
        // authorized automatically (boot=1) on publication.
        if let Some(unique_id) = router.identity.as_ref().and_then(|i| i.unique_id()) {
            security::apply_boot_acl(id, route, &unique_id);
        }
        // `key`: write-only staging (never read back), device
        // routers only. Staging never authorizes by itself.
        if route != 0 {
            kobject_add_writable_attr(
                &node,
                "key",
                || String::from("\n"),
                move |data: &[u8]| {
                    let text = core::str::from_utf8(data)
                        .map_err(|_| narf_filesystem::FsError::InvalidData)?;
                    security::stage_key(id, route, text)
                        .map_err(|_| narf_filesystem::FsError::InvalidData)
                },
            );
        }
        // `authorized` exists on device routers only (never the
        // host router) and is hidden when the level never admits
        // PCIe, as Linux hides it under dponly/nopcie.
        if route != 0 && level.pcie_ever() {
            kobject_add_writable_attr(
                &node,
                "authorized",
                move || format!("{}\n", security::device_auth(id, route).authorized_str()),
                move |data: &[u8]| {
                    let text = core::str::from_utf8(data)
                        .map_err(|_| narf_filesystem::FsError::InvalidData)?;
                    let auth = security::device_auth(id, route);
                    match auth.parse_authorize_write(text, true) {
                        Ok(AuthorizeWrite::Authorize) => {
                            if security::authorize_device(id, route) {
                                Ok(())
                            } else {
                                Err(narf_filesystem::FsError::OperationNotPermitted)
                            }
                        }
                        Ok(AuthorizeWrite::Deauthorize) => {
                            security::deauthorize_device(id, route);
                            Ok(())
                        }
                        // The secure-connect challenge is not
                        // implemented yet; refuse honestly instead
                        // of authorizing without the challenge.
                        // Clearing the staged key (`key` = empty)
                        // restores plain authorization.
                        Ok(AuthorizeWrite::AuthorizeWithKey | AuthorizeWrite::Challenge) => {
                            Err(narf_filesystem::FsError::OperationNotSupported)
                        }
                        Err(_) => Err(narf_filesystem::FsError::InvalidData),
                    }
                },
            );
        }
        for port in &router.ports {
            for retimer in &port.retimers {
                let rname = retimer_name(id, route, port.number, retimer.index);
                let rnode = get_or_create_child(&devices, &rname);
                names.push(rname);
                const_attr(&rnode, "vendor", format!("0x{:x}\n", retimer.vendor_id));
                const_attr(&rnode, "device", format!("0x{:x}\n", retimer.product_id));
                if let Some((major, minor)) = retimer.nvm_version {
                    const_attr(&rnode, "nvm_version", format!("{major:x}.{minor:x}\n"));
                }
                if let Some(status) = retimer.auth_status {
                    const_attr(&rnode, "nvm_authenticate", format!("{status}\n"));
                }
            }
        }
    }

    // Withdraw names this domain published before that are gone
    // from the snapshot (unplug, subtree detach).
    let mut published = PUBLISHED.lock();
    if let Some((_, old)) = published.iter_mut().find(|(d, _)| *d == id) {
        for stale in old.iter().filter(|n| !names.contains(n)) {
            withdraw(&devices, stale);
        }
        *old = names;
    } else {
        published.push((id, names));
    }
}

/// Withdraw every directory published for domain `id` (CM exit).
pub fn unpublish_domain(id: u32) {
    let devices = devices_dir();
    let mut published = PUBLISHED.lock();
    if let Some(pos) = published.iter().position(|(d, _)| *d == id) {
        let (_, names) = published.remove(pos);
        for name in &names {
            withdraw(&devices, name);
        }
    }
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

    fn tb_sysfs_link_attrs_from_generation_width() -> TestResult {
        if link_attrs(3, 2) != Some(("20.0 Gb/s", 2, 2))
            || link_attrs(2, 1) != Some(("10.0 Gb/s", 1, 1))
            || link_attrs(4, 1) != Some(("40.0 Gb/s", 1, 1))
            || link_attrs(3, 4) != Some(("20.0 Gb/s", 1, 3))
            || link_attrs(3, 8) != Some(("20.0 Gb/s", 3, 1))
            || link_attrs(0, 2).is_some()
            || link_attrs(3, 0).is_some()
            || link_attrs(5, 2).is_some()
            || link_attrs(3, 3).is_some()
        {
            return TestResult::Fail("tb: link attrs mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/sysfs",
        tb_sysfs_link_attrs_from_generation_width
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

    fn tb_sysfs_publish_authorized_write_admits_pcie() -> TestResult {
        // End to end: publish a domain with a host router and one
        // device router, read security/authorized as bolt would,
        // write authorized=1, and check the security model now
        // admits a PCIe tunnel; authorized=0 revokes it; a garbage
        // write is refused; unpublish withdraws the directories.
        use super::super::security;
        use super::super::topology::{Domain, Router};
        use super::super::tunnel::Protocol;

        let id = 7;
        security::__reset_security_for_test();
        let router = |route: u64| Router {
            route,
            upstream: 0,
            vendor: 0x8086,
            device: 0x15ee,
            version: 1,
            identity: None,
            nvm_version: None,
            ports: Vec::new(),
        };
        publish_domain(&Domain {
            id,
            routers: alloc::vec![router(0), router(1)],
        });
        let devices = devices_dir();
        let (Some(domain), Some(host), Some(dev)) = (
            devices.get_child("domain7"),
            devices.get_child("7-0"),
            devices.get_child("7-1"),
        ) else {
            unpublish_domain(id);
            return TestResult::Fail("tb: published dirs missing");
        };
        let ok = domain.attr_show("security").as_deref() == Some("user\n")
            && domain.attr_show("deauthorization").as_deref() == Some("1\n")
            && domain.attr_show("iommu_dma_protection").as_deref() == Some("0\n")
            && dev.attr_show("nvm_version").is_none()
            && host.attr_show("authorized").is_none()
            && dev.attr_show("authorized").as_deref() == Some("0\n")
            && dev.attr_show("vendor").as_deref() == Some("0x8086\n")
            && dev.attr_show("generation").as_deref() == Some("4\n")
            && !security::admits_tunnel(id, Protocol::Pcie, 1)
            && dev.attr_store("authorized", b"1\n") == Some(Ok(()))
            && dev.attr_show("authorized").as_deref() == Some("1\n")
            && security::admits_tunnel(id, Protocol::Pcie, 1)
            && dev
                .attr_store("authorized", b"junk\n")
                .is_some_and(|r| r.is_err())
            && security::admits_tunnel(id, Protocol::Pcie, 1)
            && dev.attr_store("authorized", b"0\n") == Some(Ok(()))
            && !security::admits_tunnel(id, Protocol::Pcie, 1);
        // A snapshot without the device withdraws its directory.
        publish_domain(&Domain {
            id,
            routers: alloc::vec![router(0)],
        });
        let withdrawn = devices.get_child("7-1").is_none();
        unpublish_domain(id);
        let gone = devices.get_child("domain7").is_none() && devices.get_child("7-0").is_none();
        security::__reset_security_for_test();
        if !ok || !withdrawn || !gone {
            return TestResult::Fail("tb: authorized publication mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/sysfs",
        tb_sysfs_publish_authorized_write_admits_pcie
    );
}
