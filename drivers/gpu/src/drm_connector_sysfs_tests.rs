// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DRM connector devices: names, links and attribute formats as
//! `drm_sysfs.c` makes them, `status` writes (force and reprobe), the EDID
//! binary attribute, hotplug uevents and the DRM core's connector state.

use super::*;
use crate::drm::card::{
    Connector, ConnectorStatus, ConnectorType, Crtc, Encoder, EncoderType, NativeOutput,
};
use crate::drm::connector_state::{noedid_modes, Dpms};
use crate::drm::ioctl::DrmModeModeInfo;
use alloc::boxed::Box;
use narf_filesystem::sysfs::{get_or_create_child, get_root};
use narf_filesystem::{UeventEnv, UeventReader};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

#[derive(Debug)]
struct Fixture;
impl crate::drm_registry::DrmCard for Fixture {
    fn name(&self) -> &str {
        "connector-fixture"
    }
    fn driver(&self) -> &str {
        "test-conn"
    }
    fn vendor_id(&self) -> u16 {
        0xf00d
    }
    fn device_id(&self) -> u16 {
        0xc0de
    }
    fn subsystem_vendor(&self) -> u16 {
        0
    }
    fn subsystem_device(&self) -> u16 {
        0
    }
    fn vbios_version(&self) -> Option<&str> {
        None
    }
    fn gpu_busy_percent(&self) -> Option<u32> {
        None
    }
    fn power_state(&self) -> &str {
        "D0"
    }
}

fn mode(width: u32, height: u32) -> crate::Mode {
    crate::Mode {
        width,
        height,
        refresh_hz: 60,
        bpp: 32,
    }
}

fn wire(width: u32, height: u32) -> DrmModeModeInfo {
    crate::drm::ioctl::mode_to_wire(&mode(width, height))
}

/// A 256-byte EDID-shaped blob (base block plus one extension).
fn edid_blob(seed: u8) -> Vec<u8> {
    (0..256u32).map(|i| (i as u8).wrapping_add(seed)).collect()
}

fn connector(id: u32, kind: ConnectorType, status: ConnectorStatus, encoder: u32) -> Connector {
    Connector {
        id,
        connector_type: kind,
        connector_type_id: 1,
        status,
        encoder_id: Some(encoder),
        modes: alloc::vec::Vec::new(),
    }
}

fn native(
    connector: u32,
    edid: Option<narf_lib::tcb_arena::TcbVec<u8>>,
    timings: narf_lib::tcb_arena::TcbVec<DrmModeModeInfo>,
) -> NativeOutput {
    NativeOutput {
        connector,
        edid,
        timings,
        broadcast_rgb: None,
        vrr_capable: None,
        colorspace: None,
        hdr_output_metadata: None,
        max_bpc: None,
        color_format: None,
    }
}

/// CRTC 10 lit, CRTC 11 off; DP-1 on CRTC 10 (a native sink with an
/// EDID), HDMI-A-1 unrouted and disconnected, eDP-1 routed to the off
/// CRTC 11, Virtual-1 unrouted.
fn fixture_card() -> Card {
    let mut card = Card::new("test-conn", "connector fixture", (1, 0, 0));
    for (id, enabled) in [(10, true), (11, false)] {
        card.crtcs.push(Crtc {
            id,
            mode: Some(mode(1920, 1080)),
            enabled,
            primary_fb: None,
            x: 0,
            y: 0,
        });
    }
    for (id, crtc) in [(20, Some(10)), (21, None), (22, Some(11)), (23, None)] {
        card.encoders.push(Encoder {
            id,
            encoder_type: EncoderType::Tmds,
            possible_crtcs: 0x3,
            possible_clones: 0,
            crtc_id: crtc,
        });
    }
    let mut dp = connector(
        30,
        ConnectorType::DisplayPort,
        ConnectorStatus::Connected,
        20,
    );
    dp.modes = [mode(1920, 1080), mode(1280, 720)].into_iter().collect();
    card.connectors.push(dp);
    card.connectors.push(connector(
        31,
        ConnectorType::HdmiA,
        ConnectorStatus::Disconnected,
        21,
    ));
    let mut edp = connector(32, ConnectorType::Edp, ConnectorStatus::Connected, 22);
    edp.modes = [mode(1366, 768)].into_iter().collect();
    card.connectors.push(edp);
    let mut virt = connector(33, ConnectorType::Virtual, ConnectorStatus::Connected, 23);
    virt.modes = [mode(1024, 768)].into_iter().collect();
    card.connectors.push(virt);
    card.native.push(native(
        30,
        Some(edid_blob(0).into_iter().collect()),
        [wire(1920, 1080), wire(1280, 720)].into_iter().collect(),
    ));
    card.native
        .push(native(31, None, narf_lib::tcb_arena::TcbVec::new()));
    card
}

/// A registered card with a sysfs minor at
/// `/sys/devices/narf-test-drm-connector-<N>/drm/card<N>`.
struct Harness {
    index: u32,
    root: String,
    minor: TcbArc<Kobject>,
}

impl Harness {
    fn new(card: Card) -> Self {
        let index = crate::drm_registry::register_drm_card_with_state(Arc::new(Fixture), card);
        let devices = get_or_create_child(&get_root(), "devices");
        let root = format!("narf-test-drm-connector-{index}");
        let drm = get_or_create_child(&get_or_create_child(&devices, &root), "drm");
        let minor = Kobject::new_child(drm, format!("card{index}"));
        kobject_add_uevent_attr(
            &minor,
            crate::drm_sysfs_bridge::card_uevent(index, "test-conn"),
        );
        minor.add_symlink("subsystem", "../../../../class/drm");
        crate::drm_sysfs_bridge::__set_card_node_for_test(index, &minor);
        Self { index, root, minor }
    }

    fn node(&self, name: &str) -> Option<TcbArc<Kobject>> {
        self.minor.get_child(&format!("card{}-{name}", self.index))
    }

    fn state(&self) -> narf_lib::tcb_arena::TcbArc<IrqSafeSpinLock<Card>> {
        crate::drm_registry::mode_state(self.index).unwrap()
    }

    /// This card's uevents among `events`.
    fn mine(&self, events: Vec<UeventEnv>) -> Vec<UeventEnv> {
        let prefix = format!("/devices/{}/", self.root);
        events
            .into_iter()
            .filter(|e| e.devpath.starts_with(&prefix))
            .collect()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        crate::drm::connector_detect::clear_connector_detect(self.index);
        remove_connectors(self.index);
        crate::drm_sysfs_bridge::__forget_card_node_for_test(self.index);
        if let Some(devices) = get_root().get_child("devices") {
            devices.remove_child(&self.root);
        }
        crate::drm_registry::unplug(self.index);
    }
}

fn extras(event: &UeventEnv) -> Vec<(&str, &str)> {
    event
        .extras
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

/// `drm_connector_enum_list`, `drm_get_connector_status_name`,
/// `drm_dpms_enum_list` and `status_store`'s `sysfs_streq` keywords.
fn smoke_drm_connector_names_and_keywords() -> TestResult {
    use ConnectorType as T;
    let names = [
        (T::Unknown, "Unknown"),
        (T::Vga, "VGA"),
        (T::Dvii, "DVI-I"),
        (T::Dvid, "DVI-D"),
        (T::Dvia, "DVI-A"),
        (T::Composite, "Composite"),
        (T::Svideo, "SVIDEO"),
        (T::Lvds, "LVDS"),
        (T::Component, "Component"),
        (T::NinePinDin, "DIN"),
        (T::DisplayPort, "DP"),
        (T::HdmiA, "HDMI-A"),
        (T::HdmiB, "HDMI-B"),
        (T::Tv, "TV"),
        (T::Edp, "eDP"),
        (T::Virtual, "Virtual"),
        (T::Dsi, "DSI"),
        (T::Dpi, "DPI"),
        (T::Writeback, "Writeback"),
        (T::Spi, "SPI"),
        (T::Usb, "USB"),
    ];
    if names.iter().any(|(t, n)| t.linux_name() != *n) {
        return TestResult::Fail("connector type name");
    }
    let mut hdmi2 = connector(1, T::HdmiA, ConnectorStatus::Connected, 0);
    hdmi2.connector_type_id = 2;
    if hdmi2.linux_name() != "HDMI-A-2" {
        return TestResult::Fail("connector name is not <type>-<type id>");
    }
    if ConnectorStatus::Connected.linux_name() != "connected"
        || ConnectorStatus::Disconnected.linux_name() != "disconnected"
        || ConnectorStatus::Unknown.linux_name() != "unknown"
    {
        return TestResult::Fail("connector status name");
    }
    if [Dpms::On, Dpms::Standby, Dpms::Suspend, Dpms::Off].map(Dpms::linux_name)
        != ["On", "Standby", "Suspend", "Off"]
    {
        return TestResult::Fail("DPMS name");
    }
    let keywords: [(&[u8], Option<ConnectorForce>); 10] = [
        (b"detect", Some(ConnectorForce::Unspecified)),
        (b"detect\n", Some(ConnectorForce::Unspecified)),
        (b"on", Some(ConnectorForce::On)),
        (b"on\n", Some(ConnectorForce::On)),
        (b"on-digital\n", Some(ConnectorForce::OnDigital)),
        (b"off\n", Some(ConnectorForce::Off)),
        (b"on\n\n", None),
        (b"on ", None),
        (b"ON", None),
        (b"", None),
    ];
    if keywords
        .iter()
        .any(|(buf, want)| ConnectorForce::from_sysfs(buf) != *want)
    {
        return TestResult::Fail("status_store keyword parsing");
    }
    let class = Kobject::new_root("drm-class-fixture");
    add_class_attrs(&class);
    if class.attr_show("version").as_deref() != Some("drm 1.1.0 20060810\n") {
        return TestResult::Fail("/sys/class/drm/version");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_names_and_keywords
);

/// `drm_sysfs_connector_add`: `card<N>-<name>` below the minor, its
/// `subsystem`/`device` links, the class link, `DEVTYPE=drm_connector`,
/// an `add` uevent each; `drm_connector_unregister` takes them away.
fn smoke_drm_connector_devices_topology() -> TestResult {
    let mut reader = UeventReader::new();
    let h = Harness::new(fixture_card());
    register_connectors(h.index);
    let class = class_register("drm");
    let names = ["DP-1", "HDMI-A-1", "eDP-1", "Virtual-1"];
    for (name, id) in names.iter().zip(30u32..) {
        let Some(node) = h.node(name) else {
            return TestResult::Fail("connector device missing or misnamed");
        };
        let full = format!("card{}-{name}", h.index);
        let path = format!("/sys/devices/{}/drm/card{}/{full}", h.root, h.index);
        if node.path() != path
            || node.get_symlink("device") != Some(format!("../../card{}", h.index))
            || node.get_symlink("subsystem").as_deref() != Some("../../../../../class/drm")
            || class.get_symlink(&full) != Some(format!("../..{}", &path[4..]))
            || node.attr_show("uevent").as_deref() != Some("DEVTYPE=drm_connector\n")
            || node.attr_show("connector_id") != Some(format!("{id}\n"))
        {
            return TestResult::Fail("connector device links, uevent or id");
        }
        if !node.attr_is_writable("status")
            || ["enabled", "dpms", "modes", "connector_id"]
                .iter()
                .any(|a| node.attr_is_writable(a))
            || !node.bin_attr_names().contains(&"edid")
            || node.bin_attr_size("edid").is_some()
            || node.has_attr("dev")
        {
            return TestResult::Fail("connector attribute group");
        }
    }
    let added = h.mine(reader.drain(32));
    if added.len() != 4
        || added
            .iter()
            .any(|e| e.action != UeventAction::Add || e.subsystem != "drm")
        || !extras(&added[0]).contains(&("DEVTYPE", "drm_connector"))
    {
        return TestResult::Fail("one add uevent per connector device");
    }
    remove_connectors(h.index);
    let removed = h.mine(reader.drain(32));
    if removed.len() != 4
        || removed.iter().any(|e| e.action != UeventAction::Remove)
        || names.iter().any(|n| h.node(n).is_some())
        || class
            .get_symlink(&format!("card{}-DP-1", h.index))
            .is_some()
    {
        return TestResult::Fail("connector devices not removed with their uevents");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_devices_topology
);

/// `status_show`, `enabled_show`, `dpms_show`, `modes_show`: exact text
/// from the card's KMS state, following routing changes.
fn smoke_drm_connector_attribute_formats() -> TestResult {
    let h = Harness::new(fixture_card());
    register_connectors(h.index);
    let (Some(dp), Some(hdmi), Some(edp), Some(virt)) = (
        h.node("DP-1"),
        h.node("HDMI-A-1"),
        h.node("eDP-1"),
        h.node("Virtual-1"),
    ) else {
        return TestResult::Fail("connector devices missing");
    };
    let show = |k: &Kobject, a: &str| k.attr_show(a).unwrap_or_default();
    let table = [
        (
            &dp,
            "connected\n",
            "enabled\n",
            "On\n",
            "1920x1080\n1280x720\n",
        ),
        (&hdmi, "disconnected\n", "disabled\n", "On\n", ""),
        (&edp, "connected\n", "enabled\n", "Off\n", "1366x768\n"),
        (&virt, "connected\n", "disabled\n", "On\n", "1024x768\n"),
    ];
    for (node, status, enabled, dpms, modes) in table {
        if show(node, "status") != status
            || show(node, "enabled") != enabled
            || show(node, "dpms") != dpms
            || show(node, "modes") != modes
        {
            return TestResult::Fail("connector attribute text");
        }
    }
    // DP-1 leaves its CRTC: disabled, and DPMS off
    // (drm_atomic_helper_update_legacy_modeset_state).
    h.state().lock().encoders[0].crtc_id = None;
    if show(&dp, "enabled") != "disabled\n" || show(&dp, "dpms") != "Off\n" {
        return TestResult::Fail("unrouted connector");
    }
    // eDP-1's CRTC comes on: DPMS follows its active state.
    h.state().lock().crtcs[1].enabled = true;
    if show(&edp, "dpms") != "On\n" {
        return TestResult::Fail("DPMS does not follow the CRTC");
    }
    // A connector whose card lost it reads nothing.
    h.state().lock().connectors.retain(|c| c.id != 33);
    if virt.attr_show_result("modes") != Err(FsError::NoDevice) {
        return TestResult::Fail("a gone connector still reads");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_attribute_formats
);

/// `edid_show` / `drm_edid_connector_property_show`: the probed blob by
/// offset, nothing past its end or without one.
fn smoke_drm_connector_edid_bin_read() -> TestResult {
    let h = Harness::new(fixture_card());
    register_connectors(h.index);
    let (Some(dp), Some(hdmi)) = (h.node("DP-1"), h.node("HDMI-A-1")) else {
        return TestResult::Fail("connector devices missing");
    };
    let edid = edid_blob(0);
    let mut buf = [0u8; 4096];
    if dp.bin_attr_read("edid", 0, &mut buf) != Some(256) || buf[..256] != edid[..] {
        return TestResult::Fail("whole EDID read");
    }
    let mut small = [0u8; 16];
    if dp.bin_attr_read("edid", 250, &mut small) != Some(6) || small[..6] != edid[250..] {
        return TestResult::Fail("EDID tail read");
    }
    if dp.bin_attr_read("edid", 256, &mut small) != Some(0)
        || dp.bin_attr_read("edid", 4096, &mut small) != Some(0)
        || hdmi.bin_attr_read("edid", 0, &mut buf) != Some(0)
    {
        return TestResult::Fail("EDID read past the end or without a blob");
    }
    // A new sink EDID reads back at once.
    h.state().lock().native[0].edid = Some(edid_blob(7).into_iter().collect());
    if dp.bin_attr_read("edid", 0, &mut buf) != Some(256) || buf[..256] != edid_blob(7)[..] {
        return TestResult::Fail("EDID not read live");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_edid_bin_read
);

/// `status_store`: `off` forces disconnected (no modes, no EDID, in
/// GETCONNECTOR's view too) with one `HOTPLUG=1`; repeating it does not
/// reprobe; `detect` restores the driver's detection; an unknown keyword
/// is EINVAL.
fn smoke_drm_connector_status_store_forces_and_reprobes() -> TestResult {
    let mut reader = UeventReader::new();
    let h = Harness::new(fixture_card());
    register_connectors(h.index);
    let _ = reader.drain(64);
    let Some(dp) = h.node("DP-1") else {
        return TestResult::Fail("DP-1 missing");
    };
    let hotplugs = |reader: &mut UeventReader| -> Option<usize> {
        let events = h.mine(reader.drain(32));
        let minor = format!("/devices/{}/drm/card{}", h.root, h.index);
        events
            .iter()
            .all(|e| {
                e.action == UeventAction::Change
                    && e.devpath == minor
                    && e.subsystem == "drm"
                    && extras(e).get(..2) == Some(&[("HOTPLUG", "1"), ("MAJOR", "226")][..])
            })
            .then_some(events.len())
    };
    if dp.attr_store("status", b"off\n") != Some(Ok(())) {
        return TestResult::Fail("status off refused");
    }
    let mut buf = [0u8; 256];
    {
        let state = h.state();
        let card = state.lock();
        if card.connector_reported_status(30) != Some(ConnectorStatus::Disconnected)
            || !card.connector_probed_modes(30).is_empty()
            || card.connector_probed_edid(30).is_some()
        {
            return TestResult::Fail("forced-off connector in GETCONNECTOR's view");
        }
    }
    if dp.attr_show("status").as_deref() != Some("disconnected\n")
        || dp.attr_show("modes").as_deref() != Some("")
        || dp.bin_attr_read("edid", 0, &mut buf) != Some(0)
        || hotplugs(&mut reader) != Some(1)
    {
        return TestResult::Fail("status off: text or HOTPLUG uevent");
    }
    // The same force again: no reprobe, no event.
    if dp.attr_store("status", b"off") != Some(Ok(())) || hotplugs(&mut reader) != Some(0) {
        return TestResult::Fail("repeated force reprobed");
    }
    // A forced connector ignores the driver's hotplug pass.
    h.state().lock().connectors[0].status = ConnectorStatus::Unknown;
    if hpd_irq_event(h.index) || hotplugs(&mut reader) != Some(0) {
        return TestResult::Fail("hotplug pass changed a forced connector");
    }
    h.state().lock().connectors[0].status = ConnectorStatus::Connected;
    if dp.attr_store("status", b"detect\n") != Some(Ok(()))
        || dp.attr_show("status").as_deref() != Some("connected\n")
        || dp.attr_show("modes").as_deref() != Some("1920x1080\n1280x720\n")
        || dp.bin_attr_read("edid", 0, &mut buf) != Some(256)
        || hotplugs(&mut reader) != Some(1)
    {
        return TestResult::Fail("status detect did not restore the detection");
    }
    // Unknown keyword: EINVAL, after a reprobe that changes nothing.
    if dp.attr_store("status", b"bogus") != Some(Err(FsError::InvalidData))
        || h.state().lock().connector_force(30) != ConnectorForce::Unspecified
        || hotplugs(&mut reader) != Some(0)
    {
        return TestResult::Fail("unknown status keyword");
    }
    // on: connected whatever the driver detects; a native card offers no
    // fallback modes it could not program.
    let Some(hdmi) = h.node("HDMI-A-1") else {
        return TestResult::Fail("HDMI-A-1 missing");
    };
    if hdmi.attr_store("status", b"on") != Some(Ok(()))
        || hdmi.attr_show("status").as_deref() != Some("connected\n")
        || hdmi.attr_show("modes").as_deref() != Some("")
        || hotplugs(&mut reader) != Some(1)
    {
        return TestResult::Fail("status on");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_status_store_forces_and_reprobes
);

/// `drm_helper_probe_single_connector_modes` for a connector forced on
/// without modes on a card that programs any timing:
/// `drm_add_modes_noedid(1024, 768)`, DP preferring 640x480, sorted as
/// `drm_mode_sort`.
fn smoke_drm_connector_forced_on_noedid_modes() -> TestResult {
    let names =
        |modes: &[DrmModeModeInfo]| -> Vec<String> { modes.iter().map(mode_name).collect() };
    if names(&noedid_modes(ConnectorType::HdmiA))
        != ["1024x768", "800x600", "800x600", "848x480", "640x480"]
        || names(&noedid_modes(ConnectorType::DisplayPort))
            != ["640x480", "1024x768", "800x600", "800x600", "848x480"]
    {
        return TestResult::Fail("no-EDID mode list or order");
    }
    let dp = noedid_modes(ConnectorType::DisplayPort);
    if dp[0].r#type != (1 << 6 | 1 << 3)
        || dp[1].r#type != 1 << 6
        || (dp[0].clock, dp[0].htotal, dp[0].vtotal, dp[0].vrefresh) != (25175, 800, 525, 60)
        || dp[0].flags != (1 << 1 | 1 << 3)
        || (dp[2].vrefresh, dp[3].vrefresh) != (60, 56)
    {
        return TestResult::Fail("no-EDID mode timing, flags or type");
    }
    let mut card = fixture_card();
    card.native.clear();
    card.connectors[1].modes.clear();
    let h = Harness::new(card);
    register_connectors(h.index);
    let Some(hdmi) = h.node("HDMI-A-1") else {
        return TestResult::Fail("HDMI-A-1 missing");
    };
    if hdmi.attr_show("modes").as_deref() != Some("")
        || hdmi.attr_store("status", b"on-digital\n") != Some(Ok(()))
        || hdmi.attr_show("modes").as_deref()
            != Some("1024x768\n800x600\n800x600\n848x480\n640x480\n")
        || h.state().lock().connector_probed_modes(31).len() != 5
        || hdmi.attr_store("status", b"detect") != Some(Ok(()))
        || hdmi.attr_show("modes").as_deref() != Some("")
    {
        return TestResult::Fail("forced-on connector modes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_forced_on_noedid_modes
);

/// Exercise the driver's publication path using the NARF connector fixture
/// in drivers/gpu/src/drm_connector_sysfs_tests.rs (6d7d1c5d63). A compositor
/// opening the card while HDMI is absent needs the reconnect event even
/// when the monitor returns with exactly the same EDID.
#[cfg(feature = "amdgpu")]
fn smoke_navi22_hdmi_reconnect_uevent() -> TestResult {
    use crate::amdgpu_navi22_kms::{publish_card, MAX_CRTCS};
    use crate::amdgpu_navi48_kms::{connector_id, RoutedConnector};

    let h = Harness::new(Card::new("amdgpu", "AMD GPU", (3, 0, 0)));
    let edid = edid_blob(3);
    let publish = |connected: bool| {
        let hdmi = RoutedConnector {
            index: 0,
            kind: ConnectorType::HdmiA,
            edid: connected.then_some(edid.as_slice()),
            offered: &[],
            crtc: None,
            possible_crtcs: (1 << MAX_CRTCS) - 1,
        };
        publish_card(
            h.index,
            &[None; MAX_CRTCS],
            &[hdmi],
            &[false],
            [false; MAX_CRTCS],
        );
    };
    publish(true);
    register_connectors(h.index);
    let Some(hdmi) = h.node("HDMI-A-1") else {
        return TestResult::Fail("missing HDMI connector");
    };
    let expected = [format!("{}", connector_id(0))];
    let mut reader = UeventReader::new();
    for (connected, status) in [(false, "disconnected\n"), (true, "connected\n")] {
        if connected && h.state().lock().set_master(1).is_err() {
            return TestResult::Fail("could not acquire DRM master while disconnected");
        }
        publish(connected);
        if card_events(&h, &mut reader).as_deref() != Some(expected.as_slice())
            || hdmi.attr_show("status").as_deref() != Some(status)
        {
            return TestResult::Fail("Navi22 HDMI change missing or stale");
        }
        publish(connected);
        if card_events(&h, &mut reader).as_deref() != Some(&[][..]) {
            return TestResult::Fail("unchanged Navi22 publication sent a duplicate event");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_navi22_hdmi_reconnect_uevent
);

/// `drm_helper_hpd_irq_event`: a connector whose status or EDID changed
/// gets `HOTPLUG=1 CONNECTOR=<id>`; a pass with nothing new sends nothing;
/// connectors leaving or joining the card take their devices with them and
/// send `HOTPLUG=1`.
fn smoke_drm_connector_hotplug_uevents() -> TestResult {
    let mut reader = UeventReader::new();
    let h = Harness::new(fixture_card());
    register_connectors(h.index);
    let _ = reader.drain(64);
    if hpd_irq_event(h.index) || !h.mine(reader.drain(32)).is_empty() {
        return TestResult::Fail("hotplug pass with nothing new");
    }
    // HDMI-A-1 gets a sink.
    {
        let state = h.state();
        let mut card = state.lock();
        card.connectors[1].status = ConnectorStatus::Connected;
        card.native[1].edid = Some(edid_blob(3).into_iter().collect());
        card.native[1].timings = [wire(3840, 2160)].into_iter().collect();
    }
    if !hpd_irq_event(h.index) {
        return TestResult::Fail("connect not reported");
    }
    let events = h.mine(reader.drain(32));
    let minor = format!("/devices/{}/drm/card{}", h.root, h.index);
    let connector_event = |e: &UeventEnv, id: &str| {
        e.action == UeventAction::Change
            && e.devpath == minor
            && e.subsystem == "drm"
            && extras(e).get(..4)
                == Some(
                    &[
                        ("HOTPLUG", "1"),
                        ("CONNECTOR", id),
                        ("MAJOR", "226"),
                        ("MINOR", &*format!("{}", h.index)),
                    ][..],
                )
    };
    if events.len() != 1 || !connector_event(&events[0], "31") {
        return TestResult::Fail("connector hotplug uevent");
    }
    if h.node("HDMI-A-1")
        .and_then(|n| n.attr_show("modes"))
        .as_deref()
        != Some("3840x2160\n")
    {
        return TestResult::Fail("connected sink's modes");
    }
    // DP-1's monitor is swapped (same status, new EDID) and eDP-1 goes.
    {
        let state = h.state();
        let mut card = state.lock();
        card.native[0].edid = Some(edid_blob(9).into_iter().collect());
        card.connectors[2].status = ConnectorStatus::Disconnected;
    }
    let events = h.mine(reader.drain(32));
    if !events.is_empty() || !hpd_irq_event(h.index) {
        return TestResult::Fail("EDID change or disconnect not reported");
    }
    let events = h.mine(reader.drain(32));
    if events.len() != 2 || !connector_event(&events[0], "30") || !connector_event(&events[1], "32")
    {
        return TestResult::Fail("one uevent per changed connector");
    }
    // Virtual-1 leaves the card (an MST branch going away).
    h.state().lock().connectors.retain(|c| c.id != 33);
    if !hpd_irq_event(h.index) || h.node("Virtual-1").is_some() {
        return TestResult::Fail("connector device outlived its connector");
    }
    let events = h.mine(reader.drain(32));
    let removed = events
        .iter()
        .any(|e| e.action == UeventAction::Remove && e.devpath.ends_with("-Virtual-1"));
    let hotplug = events.iter().any(|e| {
        e.action == UeventAction::Change
            && e.devpath == minor
            && extras(e).get(..2) == Some(&[("HOTPLUG", "1"), ("MAJOR", "226")][..])
    });
    if events.len() != 2 || !removed || !hotplug {
        return TestResult::Fail("connector removal uevents");
    }
    // And a connector joins.
    h.state().lock().connectors.push(Connector {
        id: 34,
        connector_type: ConnectorType::DisplayPort,
        connector_type_id: 2,
        status: ConnectorStatus::Disconnected,
        encoder_id: None,
        modes: alloc::vec::Vec::new(),
    });
    if !hpd_irq_event(h.index) {
        return TestResult::Fail("connector addition not reported");
    }
    let events = h.mine(reader.drain(32));
    let added = events
        .iter()
        .any(|e| e.action == UeventAction::Add && e.devpath.ends_with("-DP-2"));
    if events.len() != 2
        || !added
        || h.node("DP-2")
            .and_then(|n| n.attr_show("connector_id"))
            .as_deref()
            != Some("34\n")
    {
        return TestResult::Fail("connector addition uevents");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_hotplug_uevents
);

/// GETCONNECTOR reports the forced status and modes the sysfs files show.
fn smoke_drm_connector_getconnector_honours_force() -> TestResult {
    let mut card = fixture_card();
    card.store_connector_force(30, Some(ConnectorForce::Off));
    let mut arg = [0u8; 80];
    arg[48..52].copy_from_slice(&30u32.to_le_bytes());
    let Ok(crate::drm::ioctl::DrmIoctlResult::GetConnector(info, modes)) =
        crate::drm::ioctl::dispatch(
            &mut card,
            0xA7,
            &arg,
            &crate::drm::render_node::DrmFileCtx::primary_master(),
        )
    else {
        return TestResult::Fail("GETCONNECTOR failed");
    };
    if info.connection != ConnectorStatus::Disconnected as u32 || !modes.is_empty() {
        return TestResult::Fail("GETCONNECTOR ignored the force");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_getconnector_honours_force
);

/// Events on card `h`'s primary minor since the last drain, as
/// (`CONNECTOR` value or "", the first extras) — `HOTPLUG=1` alone or with
/// `CONNECTOR=<id>`.
fn card_events(h: &Harness, reader: &mut UeventReader) -> Option<Vec<String>> {
    let minor = format!("/devices/{}/drm/card{}", h.root, h.index);
    let mut out = Vec::new();
    for e in h.mine(reader.drain(32)) {
        if e.action != UeventAction::Change || e.devpath != minor || e.subsystem != "drm" {
            return None;
        }
        let x = extras(&e);
        match x.as_slice() {
            [("HOTPLUG", "1"), ("CONNECTOR", id), ..] => out.push(String::from(*id)),
            [("HOTPLUG", "1"), ("MAJOR", "226"), ..] => out.push(String::new()),
            _ => return None,
        }
    }
    Some(out)
}

/// `status_store` → `drm_helper_probe_detect`: the card's `->detect` runs
/// for every unforced reprobe (`detect`, or a refused keyword on an
/// unforced connector) and never for a forced one; a sense that
/// contradicts the published status is the connector's status, with
/// `HOTPLUG=1`, until the driver's hotplug pass publishes another, which
/// sends nothing more; a sink sensed gone loses its modes and EDID.
fn smoke_drm_connector_status_detect_callback() -> TestResult {
    use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};
    let mut reader = UeventReader::new();
    let h = Harness::new(fixture_card());
    register_connectors(h.index);
    let _ = reader.drain(64);
    // 0: nothing sensed; 1: connected; 2: disconnected.
    let sense = Arc::new(AtomicU8::new(0));
    let calls = Arc::new(AtomicU32::new(0));
    let asked = Arc::new(AtomicU32::new(0));
    {
        let (sense, calls, asked) = (sense.clone(), calls.clone(), asked.clone());
        crate::drm::connector_detect::set_connector_detect(
            h.index,
            Arc::new(move |connector| {
                calls.fetch_add(1, Ordering::AcqRel);
                asked.store(connector, Ordering::Release);
                match sense.load(Ordering::Acquire) {
                    1 => Some(ConnectorStatus::Connected),
                    2 => Some(ConnectorStatus::Disconnected),
                    _ => None,
                }
            }),
        );
    }
    let (Some(dp), Some(hdmi)) = (h.node("DP-1"), h.node("HDMI-A-1")) else {
        return TestResult::Fail("connector devices missing");
    };
    let count = || calls.load(Ordering::Acquire);
    // Nothing sensed: the published detection stands, nothing is sent.
    if hdmi.attr_store("status", b"detect\n") != Some(Ok(()))
        || count() != 1
        || asked.load(Ordering::Acquire) != 31
        || hdmi.attr_show("status").as_deref() != Some("disconnected\n")
        || card_events(&h, &mut reader).as_deref() != Some(&[][..])
    {
        return TestResult::Fail("detect with nothing sensed");
    }
    // A sink sensed before the driver published it.
    sense.store(1, Ordering::Release);
    if hdmi.attr_store("status", b"detect") != Some(Ok(()))
        || count() != 2
        || hdmi.attr_show("status").as_deref() != Some("connected\n")
        || h.state().lock().connector_reported_status(31) != Some(ConnectorStatus::Connected)
        || card_events(&h, &mut reader).as_deref() != Some(&[String::new()][..])
    {
        return TestResult::Fail("sensed sink not reported with HOTPLUG=1");
    }
    // An unrelated publication keeps the sense; the driver's own
    // publication of the sink replaces it without a second event.
    if hpd_irq_event(h.index)
        || hdmi.attr_show("status").as_deref() != Some("connected\n")
        || card_events(&h, &mut reader).as_deref() != Some(&[][..])
    {
        return TestResult::Fail("sense lost to an unrelated pass");
    }
    {
        let state = h.state();
        let mut card = state.lock();
        card.connectors[1].status = ConnectorStatus::Connected;
        card.native[1].edid = Some(edid_blob(5).into_iter().collect());
        card.native[1].timings = [wire(3840, 2160)].into_iter().collect();
    }
    if hpd_irq_event(h.index)
        || card_events(&h, &mut reader).as_deref() != Some(&[][..])
        || hdmi.attr_show("modes").as_deref() != Some("3840x2160\n")
    {
        return TestResult::Fail("driver catching up with the sense sent an event");
    }
    // The spent sense does not come back when the sink then goes.
    h.state().lock().connectors[1].status = ConnectorStatus::Disconnected;
    if !hpd_irq_event(h.index)
        || hdmi.attr_show("status").as_deref() != Some("disconnected\n")
        || card_events(&h, &mut reader).as_deref() != Some(&[String::from("31")][..])
    {
        return TestResult::Fail("spent sense revived");
    }
    // DP-1's sink sensed gone: disconnected, without modes or EDID.
    sense.store(2, Ordering::Release);
    let mut buf = [0u8; 256];
    if dp.attr_store("status", b"detect") != Some(Ok(()))
        || dp.attr_show("status").as_deref() != Some("disconnected\n")
        || dp.attr_show("modes").as_deref() != Some("")
        || dp.bin_attr_read("edid", 0, &mut buf) != Some(0)
        || !h.state().lock().connector_probed_modes(30).is_empty()
        || card_events(&h, &mut reader).as_deref() != Some(&[String::new()][..])
    {
        return TestResult::Fail("sink sensed gone");
    }
    h.state().lock().connectors[0].status = ConnectorStatus::Disconnected;
    if hpd_irq_event(h.index)
        || dp.attr_show("status").as_deref() != Some("disconnected\n")
        || card_events(&h, &mut reader).as_deref() != Some(&[][..])
    {
        return TestResult::Fail("driver confirming the sensed unplug sent an event");
    }
    // Forced: no ->detect, whatever is written; a refused keyword
    // reprobes (and detects) only an unforced connector.
    let before = count();
    if hdmi.attr_store("status", b"on") != Some(Ok(()))
        || hdmi.attr_store("status", b"off") != Some(Ok(()))
        || hdmi.attr_store("status", b"bogus") != Some(Err(FsError::InvalidData))
        || count() != before
    {
        return TestResult::Fail("->detect ran for a forced connector");
    }
    if hdmi.attr_store("status", b"detect") != Some(Ok(()))
        || count() != before + 1
        || hdmi.attr_store("status", b"bogus") != Some(Err(FsError::InvalidData))
        || count() != before + 2
    {
        return TestResult::Fail("unforced reprobe skipped ->detect");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_status_detect_callback
);

/// `drm_helper_probe_detect` is the driver's: an unplugged card, or one
/// without a callback, senses nothing.
fn smoke_drm_connector_detect_registry() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    let h = Harness::new(fixture_card());
    let calls = Arc::new(AtomicU32::new(0));
    if crate::drm::connector_detect::detect(h.index, 30).is_some() {
        return TestResult::Fail("detect without a callback");
    }
    {
        let calls = calls.clone();
        crate::drm::connector_detect::set_connector_detect(
            h.index,
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::AcqRel);
                Some(ConnectorStatus::Unknown)
            }),
        );
    }
    if crate::drm::connector_detect::detect(h.index, 30) != Some(ConnectorStatus::Unknown)
        || calls.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("registered callback not run");
    }
    crate::drm::connector_detect::clear_connector_detect(h.index);
    if crate::drm::connector_detect::detect(h.index, 30).is_some() {
        return TestResult::Fail("cleared callback still runs");
    }
    {
        let calls = calls.clone();
        crate::drm::connector_detect::set_connector_detect(
            h.index,
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::AcqRel);
                Some(ConnectorStatus::Connected)
            }),
        );
    }
    crate::drm_registry::unplug(h.index);
    if crate::drm::connector_detect::detect(h.index, 30).is_some()
        || calls.load(Ordering::Acquire) != 1
    {
        return TestResult::Fail("an unplugged card's driver was asked");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_detect_registry
);

/// A DDC bus below the harness's device, for the `ddc` link.
#[derive(Debug)]
struct DdcBus(String, String);

#[async_trait::async_trait]
impl narf_drivers_i2c::I2cBus for DdcBus {
    async fn transfer(
        &self,
        _addr: u8,
        _ops: &mut [narf_drivers_i2c::I2cOp<'_>],
    ) -> Result<(), narf_drivers_i2c::I2cError> {
        Err(narf_drivers_i2c::I2cError::Nack)
    }

    fn name(&self) -> &str {
        &self.0
    }

    fn sysfs_parent(&self) -> Option<String> {
        Some(self.1.clone())
    }
}

fn smoke_drm_connector_ddc_link() -> TestResult {
    let h = Harness::new(fixture_card());
    let key = 0xddc0_0000u64 + u64::from(h.index);
    let bus = |name: &str| Arc::new(DdcBus(format!("{name}-{}", h.index), h.root.clone()));
    let (Some(hdmi), Some(dp)) = (
        crate::drm_i2c::register(key, bus("ddc-test-hdmi")),
        crate::drm_i2c::register(key, bus("ddc-test-dp")),
    ) else {
        return TestResult::Fail("test DDC adapters must register");
    };
    // Recorded before the connector devices exist, then after.
    crate::drm_i2c::set_connector_ddc(h.index, 31, hdmi.clone());
    register_connectors(h.index);
    crate::drm_i2c::set_connector_ddc(h.index, 30, dp.clone());
    let link = |name: &str| h.node(name).and_then(|n| n.get_symlink("ddc"));
    let r = if link("HDMI-A-1") != Some(format!("../../../i2c-{}", hdmi.nr())) {
        Err("an HDMI connector links its DDC adapter as ddc")
    } else if link("DP-1") != Some(format!("../../../i2c-{}", dp.nr())) {
        Err("a ddc recorded after the device was made is linked")
    } else if link("eDP-1").is_some() || link("Virtual-1").is_some() {
        Err("a connector without a DDC adapter has no ddc link")
    } else if !crate::drm_i2c::unregister(&dp)
        || link("DP-1").is_some()
        || crate::drm_i2c::connector_ddc(h.index, 30).is_some()
    {
        Err("the ddc link goes with its adapter")
    } else {
        Ok(())
    };
    crate::drm_i2c::unregister_card(key);
    remove_connectors(h.index);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/gpu/drm_connector_sysfs",
    smoke_drm_connector_ddc_link
);
