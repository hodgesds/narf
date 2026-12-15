// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for UCSI alternate modes in the Type-C class and DisplayPort Alt
//! Mode over UCSI, against a fake PPM command path and a fake mux that the
//! connector's firmware node names. They check:
//! - the connector's modes (the DisplayPort VDO completed) and the
//!   partner's, with the DisplayPort driver bound;
//! - the DisplayPort driver's Enter / Status / Configure, answered by the
//!   emulation, with GET_CURRENT_CAM and SET_NEW_CAM as sent;
//! - the mux states that result;
//! - Exit through `active`;
//! - a mode firmware entered (CAM current), where the mux is left alone;
//! - a PPM without mode override, where nothing is sent;
//! - the `displayport` reference as the connector HPD is reported for.
//!
//! Expected values follow `drivers/usb/typec/ucsi/ucsi.c`
//! (`ucsi_register_altmodes`, `ucsi_altmode_update_active`) and
//! `drivers/usb/typec/ucsi/displayport.c`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_drivers_extcon::fwnode::{install_backend, Fwnode, FwnodeBackend, FwnodeKind};
use narf_drivers_extcon::typec::altmodes::TypecAltmode;
use narf_drivers_extcon::typec::TypecConnector;
use narf_drivers_extcon::typec_mux::{
    typec_mux_register, TypecAltmodeRef, TypecDisplayportData, TypecMuxData, TypecMuxDesc,
    TypecMuxFuture, TypecMuxOps, TypecMuxState, TYPEC_DP_STATE_D, TYPEC_STATE_SAFE,
    USB_TYPEC_DP_MODE, USB_TYPEC_DP_SID,
};
use narf_drivers_extcon::usb_role::{install_work_spawner, SysfsParent, UsbRoleWork};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{publish, AltMode, Connector, CONNECTORS, TYPEC};
use crate::dp_gpu_bridge::{
    __test_reset_bridges, register_bridge, registered_bridges, DpAltModeGpuBridge, DpBridgeError,
    DpLinkConfig,
};
use crate::fwnode_acpi::acpi_parent;
use crate::typec_devices::{UCSI_CAP_ALT_MODE_DETAILS, UCSI_PWR_OPMODE_PD};
use crate::typec_displayport::{dp_altmode, DpState, DRIVER_NAME};
use crate::typec_dp::{DP_STATUS_CON_UFP_D, DP_STATUS_ENABLED, DP_STATUS_PREFER_MULTI_FUNC};
use crate::ucsi_altmodes::{
    register_ppm, ucsi_connector_number, unregister_ppm, PpmCommands, PpmFuture,
    UCSI_CAP_ALT_MODE_OVERRIDE, UCSI_GET_CURRENT_CAM,
};
use crate::ucsi_displayport::{ucsi_cmd_set_new_cam, ucsi_dp};

const PPM: &str = "\\_SB.UBTC";
const CR01: &str = "\\_SB.UBTC.CR01";
const CON0: &str = "\\_SB.PCI0.PMC.MUX.CON0";
/// The display connector the connector's `_DSD` `displayport` names.
const DD02: &str = "\\_SB.PCI0.GFX0.DD02";

/// The connector's DisplayPort mode as the PPM reports it (DFP_D, DP
/// signalling), and as registered once completed.
const PORT_DP_VDO: u32 = 0x0000_0006;
const PORT_DP_VDO_COMPLETED: u32 = 0x001c_1c46;
/// The partner's: a USB-C to DP cable (UFP_D, pin assignments C / D / E).
const PARTNER_DP_VDO: u32 = 0x0000_1c05;
/// The Status VDO the emulation guesses for that connector: a UFP_D
/// connected, multi-function preferred (pin assignment D).
const GUESSED_STATUS: u32 = DP_STATUS_ENABLED | DP_STATUS_CON_UFP_D | DP_STATUS_PREFER_MULTI_FUNC;
/// The Configure VDO the driver picks from it: UFP_U as UFP_D, DP
/// signalling, pin assignment D.
const CONF_D: u32 = 0x0000_0806;

/// A PPM whose connector references the mux node as its mode switch and
/// a GPU child as its DisplayPort connector.
#[derive(Debug)]
struct FakeAcpi;
static FAKE_ACPI: FakeAcpi = FakeAcpi;

impl FwnodeBackend for FakeAcpi {
    fn property_present(&self, node: &Fwnode, name: &str) -> bool {
        self.find_reference(node, name, 0).is_some()
    }
    fn property_read_u32(&self, _: &Fwnode, _: &str) -> Option<u32> {
        None
    }
    fn property_match_string(&self, _: &Fwnode, _: &str, _: &str) -> bool {
        false
    }
    fn find_reference(&self, node: &Fwnode, name: &str, index: usize) -> Option<Fwnode> {
        if node.id() != CR01 || index != 0 {
            return None;
        }
        match name {
            "mode-switch" => Some(Fwnode::Acpi(CON0.to_string())),
            "displayport" => Some(Fwnode::Acpi(DD02.to_string())),
            _ => None,
        }
    }
    fn parent(&self, node: &Fwnode) -> Option<Fwnode> {
        acpi_parent(node.id()).map(Fwnode::Acpi)
    }
    fn children(&self, node: &Fwnode) -> Vec<Fwnode> {
        if node.id() == PPM {
            vec![Fwnode::Acpi(CR01.to_string())]
        } else {
            Vec::new()
        }
    }
    fn name(&self, node: &Fwnode) -> String {
        node.id().rsplit('.').next().unwrap_or("").to_string()
    }
}

/// The PPM's command path: logs each command; GET_CURRENT_CAM answers
/// `cam`.
struct FakePpm {
    cam: AtomicU8,
    log: IrqSafeSpinLock<Vec<u64>>,
}

impl FakePpm {
    fn take(&self) -> Vec<u64> {
        core::mem::take(&mut *self.log.lock())
    }
}

impl PpmCommands for FakePpm {
    fn command<'a>(&'a self, command: u64, data: &'a mut [u8]) -> PpmFuture<'a> {
        self.log.lock().push(command);
        let mut len = 0;
        if command & 0xff == UCSI_GET_CURRENT_CAM {
            if let Some(b) = data.first_mut() {
                *b = self.cam.load(Ordering::Relaxed);
                len = 1;
            }
        }
        Box::pin(core::future::ready(Ok(len)))
    }
}

struct Mux(IrqSafeSpinLock<Vec<TypecMuxState>>);

impl Mux {
    /// The states sent for an alternate mode (the USB / safe states of
    /// connect and disconnect carry none).
    fn take_altmode(&self) -> Vec<TypecMuxState> {
        core::mem::take(&mut *self.0.lock())
            .into_iter()
            .filter(|s| s.alt.is_some())
            .collect()
    }
}

impl TypecMuxOps for Mux {
    fn set(&self, state: TypecMuxState) -> TypecMuxFuture<'_> {
        self.0.lock().push(state);
        Box::pin(core::future::ready(Ok(())))
    }
}

static QUEUED: IrqSafeSpinLock<Vec<UsbRoleWork>> = IrqSafeSpinLock::new(Vec::new());

fn queue_work(work: UsbRoleWork) {
    QUEUED.lock().push(work);
}

/// Run the queued class work, and the work it queues, in order.
fn run_queued() -> usize {
    let mut n = 0;
    while n < 64 {
        let work = core::mem::take(&mut *QUEUED.lock());
        if work.is_empty() {
            break;
        }
        for w in work {
            n += 1;
            wait(w);
        }
    }
    n
}

fn wait<F: core::future::Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

fn reset() {
    CONNECTORS.lock().clear();
    TYPEC.lock().clear();
    unregister_ppm(PPM);
    narf_drivers_extcon::class::__reset_for_test();
    narf_drivers_extcon::typec_class::__reset_for_test();
    narf_drivers_extcon::usb_role::__reset_for_test();
    narf_drivers_extcon::typec_mux::__reset_for_test();
    // Work queued by the teardown is dropped unrun, outside the lock.
    let queued = core::mem::take(&mut *QUEUED.lock());
    drop(queued);
}

fn dp_state(mode: u64, data: TypecMuxData) -> TypecMuxState {
    TypecMuxState {
        alt: Some(TypecAltmodeRef {
            svid: USB_TYPEC_DP_SID,
            mode: USB_TYPEC_DP_MODE,
        }),
        mode,
        data,
    }
}

fn dp_data(status: u32, conf: u32) -> TypecMuxData {
    TypecMuxData::DisplayPort(TypecDisplayportData { status, conf })
}

fn get_current_cam() -> u64 {
    UCSI_GET_CURRENT_CAM | ucsi_connector_number(1)
}

/// Connector 1 with a UFP partner under a PD contract. The connector has
/// DisplayPort and Thunderbolt modes, the partner DisplayPort; `cam` is
/// the current CAM.
fn connected(features: u16, cam: Option<u8>) -> Connector {
    let mut c = Connector::new(PPM, 1);
    c.available = true;
    c.connected = true;
    c.partner_type = 2;
    c.reversed = Some(false);
    c.usb = true;
    c.capability = 1 << 2;
    c.power_mode = UCSI_PWR_OPMODE_PD;
    c.ppm_version = 0x0200;
    c.ppm_features = features;
    c.modes = vec![
        AltMode {
            index: 0,
            svid: USB_TYPEC_DP_SID,
            vdo: PORT_DP_VDO,
        },
        AltMode {
            index: 1,
            svid: 0x8087,
            vdo: 0x0000_0001,
        },
    ];
    c.partner_modes = vec![AltMode {
        index: 0,
        svid: USB_TYPEC_DP_SID,
        vdo: PARTNER_DP_VDO,
    }];
    c.partner_altmodes = Some(1);
    c.active_mode = cam.and_then(|i| c.modes.get(usize::from(i)).copied());
    c
}

fn disconnected(features: u16) -> Connector {
    let c = connected(features, None);
    let mut off = Connector::new(PPM, 1);
    off.available = true;
    off.capability = c.capability;
    off.ppm_version = c.ppm_version;
    off.ppm_features = features;
    off.modes = c.modes;
    off
}

fn typec() -> Option<Arc<TypecConnector>> {
    TYPEC
        .lock()
        .iter()
        .find(|(path, number, _)| path == PPM && *number == 1)
        .map(|(_, _, c)| c.clone())
}

fn show(alt: &TypecAltmode, attr: &str) -> Option<String> {
    alt.kobject()?.attr_show(attr)
}

fn store(alt: &TypecAltmode, group: Option<&str>, attr: &str, buf: &[u8]) -> Option<bool> {
    let node = alt.kobject()?;
    let node = match group {
        Some(g) => node.get_child(g)?,
        None => node,
    };
    node.attr_store(attr, buf).map(|r| r.is_ok())
}

/// Common setup; `body` runs with the PPM and mux registered.
fn with_fixture(body: fn(&FakePpm, &Mux) -> Result<(), &'static str>) -> TestResult {
    reset();
    let previous = install_backend(FwnodeKind::Acpi, Some(&FAKE_ACPI));
    let spawner = install_work_spawner(Some(queue_work));
    let ppm = Arc::new(FakePpm {
        cam: AtomicU8::new(0xff),
        log: IrqSafeSpinLock::new(Vec::new()),
    });
    let mux = Arc::new(Mux(IrqSafeSpinLock::new(Vec::new())));
    let r = (|| {
        register_ppm(PPM, ppm.clone());
        typec_mux_register(TypecMuxDesc {
            fwnode: Some(Fwnode::Acpi(CON0.to_string())),
            name: Some("CON0".to_string()),
            parent_name: "INTC105C:00".to_string(),
            parent: SysfsParent::Virtual,
            ops: mux.clone(),
        })
        .map_err(|_| "mux registration failed")?;
        crate::typec_displayport::typec_displayport_init();
        body(&ppm, &mux)
    })();
    reset();
    install_backend(FwnodeKind::Acpi, previous);
    install_work_spawner(spawner);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// The connector's and the partner's DisplayPort modes, and the PPM
/// commands that configuring them took.
type Configured = (Arc<TypecAltmode>, Arc<TypecAltmode>, Vec<u64>);

/// Connect, then run DisplayPort Alt Mode to the configured state.
fn enter_and_configure(
    features: u16,
    ppm: &FakePpm,
    mux: &Mux,
) -> Result<Configured, &'static str> {
    wait(publish(&connected(features, None)));
    let typec = typec().ok_or("no class port")?;
    let port = typec.port_altmodes();
    let partner = typec.partner_altmodes();
    let (Some(a), Some(p)) = (port.first().cloned(), partner.first().cloned()) else {
        return Err("connector or partner modes missing");
    };
    let dp = dp_altmode(&p).ok_or("typec_displayport did not bind")?;
    if dp.state() != DpState::Enter || p.is_active() {
        return Err("partner mode not waiting to enter");
    }
    let _ = mux.take_altmode();
    let _ = ppm.take();
    run_queued();
    let commands = ppm.take();
    if mux.take_altmode()
        != vec![
            dp_state(TYPEC_STATE_SAFE, TypecMuxData::None),
            dp_state(TYPEC_STATE_SAFE, dp_data(GUESSED_STATUS, CONF_D)),
            dp_state(TYPEC_DP_STATE_D, dp_data(GUESSED_STATUS, CONF_D)),
        ]
    {
        return Err("mux not safe, safe, DP state D with the VDOs");
    }
    if !p.is_active() || dp.state() != DpState::Idle || dp.data().conf != CONF_D {
        return Err("DisplayPort not configured");
    }
    Ok((a, p, commands))
}

/// Registration and sysfs of both sides' modes; DisplayPort with mode
/// override: GET_CURRENT_CAM on Enter, SET_NEW_CAM with the Configure VDO,
/// SET_NEW_CAM to leave on `active` = no; the partner's modes go at
/// disconnect with the emulation reset.
fn ucsi_override(ppm: &FakePpm, mux: &Mux) -> Result<(), &'static str> {
    let features = UCSI_CAP_ALT_MODE_DETAILS | UCSI_CAP_ALT_MODE_OVERRIDE;
    let (a, p, commands) = enter_and_configure(features, ppm, mux)?;
    let typec = typec().ok_or("no class port")?;
    let port = typec.port_altmodes();
    if port.len() != 2
        || a.vdo() != PORT_DP_VDO_COMPLETED
        || show(&a, "vdo").as_deref() != Some("0x001c1c46\n")
        || show(&a, "svid").as_deref() != Some("ff01\n")
        || port[1].svid() != 0x8087
        || port[1].mode() != 1
        || port[1].ops().is_some()
        || typec.partner_altmodes().len() != 1
        || p.driver_name() != Some(DRIVER_NAME)
        || p.partner().is_none_or(|q| !Arc::ptr_eq(&q, &a))
        || show(&p, "active").as_deref() != Some("yes\n")
    {
        return Err("connector or partner modes registered wrong");
    }
    if commands != vec![get_current_cam(), ucsi_cmd_set_new_cam(1, true, 0, CONF_D)] {
        return Err("Enter / Configure not GET_CURRENT_CAM then SET_NEW_CAM");
    }
    let emu = ucsi_dp(&a).ok_or("no emulation")?;
    if !emu.initialized() || emu.data().conf != CONF_D || emu.data().status != GUESSED_STATUS {
        return Err("emulation state wrong");
    }

    // Leave: the safe state, SET_NEW_CAM without enter; the ACK drops it.
    if store(&p, None, "active", b"no") != Some(true) {
        return Err("active = no failed");
    }
    if ppm.take() != vec![ucsi_cmd_set_new_cam(1, false, 0, 0)]
        || mux.take_altmode() != vec![dp_state(TYPEC_STATE_SAFE, TypecMuxData::None)]
    {
        return Err("exit not safe state then SET_NEW_CAM");
    }
    run_queued();
    if p.is_active() || show(&p, "active").as_deref() != Some("no\n") {
        return Err("Exit ACK left the mode active");
    }

    // Disconnect: the partner's modes go, the emulation forgets it.
    wait(publish(&disconnected(features)));
    run_queued();
    if !typec.partner_altmodes().is_empty()
        || typec.port_altmodes().len() != 2
        || emu.initialized()
        || emu.data() != TypecDisplayportData::default()
    {
        return Err("disconnect left partner modes or emulation state");
    }
    Ok(())
}

fn smoke_ucsi_altmodes_dp_override() -> TestResult {
    with_fixture(ucsi_override)
}
kernel_test_in!(
    "drivers/usbpd/ucsi-altmodes",
    smoke_ucsi_altmodes_dp_override
);

/// Firmware already in DisplayPort (CAM 0) at connect: the partner mode
/// registers active, the driver's Enter goes no further, and nothing
/// reaches the PPM or the mux. A CAM change follows to inactive.
fn ucsi_firmware_entered(ppm: &FakePpm, mux: &Mux) -> Result<(), &'static str> {
    let features = UCSI_CAP_ALT_MODE_DETAILS | UCSI_CAP_ALT_MODE_OVERRIDE;
    wait(publish(&connected(features, Some(0))));
    let typec = typec().ok_or("no class port")?;
    let p = typec
        .partner_altmodes()
        .first()
        .cloned()
        .ok_or("no partner mode")?;
    let dp = dp_altmode(&p).ok_or("typec_displayport did not bind")?;
    if !p.is_active() {
        return Err("CAM 0 did not activate the partner mode");
    }
    let _ = mux.take_altmode();
    run_queued();
    if !ppm.take().is_empty()
        || !mux.take_altmode().is_empty()
        || dp.state() != DpState::Idle
        || dp.data().conf != 0
    {
        return Err("a mode firmware entered reached the PPM or the mux");
    }
    // Firmware leaves the mode: the CAM change makes it inactive.
    wait(publish(&connected(features, None)));
    if p.is_active() {
        return Err("CAM change left the partner mode active");
    }
    Ok(())
}

fn smoke_ucsi_altmodes_firmware_entered() -> TestResult {
    with_fixture(ucsi_firmware_entered)
}
kernel_test_in!(
    "drivers/usbpd/ucsi-altmodes",
    smoke_ucsi_altmodes_firmware_entered
);

/// Without mode override: the first Enter and Configure are answered and
/// the mux follows, but SET_NEW_CAM is never sent; a later Configure and
/// an Exit are refused.
fn ucsi_no_override(ppm: &FakePpm, mux: &Mux) -> Result<(), &'static str> {
    let (a, p, commands) = enter_and_configure(UCSI_CAP_ALT_MODE_DETAILS, ppm, mux)?;
    if commands != vec![get_current_cam()] {
        return Err("SET_NEW_CAM sent without override");
    }
    if !ucsi_dp(&a).is_some_and(|e| e.initialized()) {
        return Err("emulation not initialized");
    }
    // A new pin assignment: refused, the mux back to state D.
    if store(&p, Some("displayport"), "pin_assignment", b"C") != Some(false) {
        return Err("Configure accepted without override");
    }
    if mux.take_altmode()
        != vec![
            dp_state(TYPEC_STATE_SAFE, dp_data(GUESSED_STATUS, CONF_D)),
            dp_state(TYPEC_DP_STATE_D, dp_data(GUESSED_STATUS, CONF_D)),
        ]
        || !ppm.take().is_empty()
    {
        return Err("refused Configure: mux not restored or PPM reached");
    }
    // Without mode control the partner mode's `active` is read-only
    // (Linux typec_altmode_attr_is_visible: 0444), so the store is
    // refused before any Exit reaches the PPM.
    if store(&p, None, "active", b"no").is_some() || !p.is_active() || !ppm.take().is_empty() {
        return Err("Exit accepted without override");
    }
    let _ = run_queued();
    Ok(())
}

fn smoke_ucsi_altmodes_dp_no_override() -> TestResult {
    with_fixture(ucsi_no_override)
}
kernel_test_in!(
    "drivers/usbpd/ucsi-altmodes",
    smoke_ucsi_altmodes_dp_no_override
);

/// A GPU whose display connectors take out-of-band HPD and record it.
#[derive(Debug)]
struct OobGpu(IrqSafeSpinLock<Vec<(Fwnode, bool)>>);

impl DpAltModeGpuBridge for OobGpu {
    fn name(&self) -> &'static str {
        "ucsi-altmodes-test-gpu"
    }
    fn enter_dp_mode(&self, _: &DpLinkConfig) -> Result<(), DpBridgeError> {
        Err(DpBridgeError::NoSuchConnector)
    }
    fn oob_hotplug_event(&self, fwnode: &Fwnode, connected: bool) -> Result<(), DpBridgeError> {
        self.0.lock().push((fwnode.clone(), connected));
        Ok(())
    }
}

/// `dp_altmode_probe`: the connector's `displayport` reference (an ACPI
/// `_DSD` reference to a GPU child), not the connector's own node, is the
/// display connector the driver reports HPD for; removing the mode at
/// disconnect reports it disconnected.
fn ucsi_displayport_reference(ppm: &FakePpm, mux: &Mux) -> Result<(), &'static str> {
    let saved = registered_bridges();
    let gpu = Arc::new(OobGpu(IrqSafeSpinLock::new(Vec::new())));
    register_bridge(gpu.clone());
    let r = (|| {
        let features = UCSI_CAP_ALT_MODE_DETAILS | UCSI_CAP_ALT_MODE_OVERRIDE;
        enter_and_configure(features, ppm, mux)?;
        if !gpu.0.lock().is_empty() {
            return Err("HPD reported without an HPD in the Status VDO");
        }
        wait(publish(&disconnected(features)));
        run_queued();
        if *gpu.0.lock() != vec![(Fwnode::Acpi(DD02.to_string()), false)] {
            return Err("removal did not report the displayport connector disconnected");
        }
        Ok(())
    })();
    __test_reset_bridges();
    for b in saved {
        register_bridge(b);
    }
    r
}

fn smoke_ucsi_altmodes_displayport_reference() -> TestResult {
    with_fixture(ucsi_displayport_reference)
}
kernel_test_in!(
    "drivers/usbpd/ucsi-altmodes",
    smoke_ucsi_altmodes_displayport_reference
);
