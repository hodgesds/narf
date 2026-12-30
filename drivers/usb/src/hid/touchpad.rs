// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB-HID Precision Touchpad (PTP) driver — clean-room.
//!
//! Bridges the kernel's HID Report-protocol parser
//! (`narf_hid::descriptor` / `narf_hid::report` / `narf_hid::ptp`)
//! into the USB-HID supervisor pipeline so a non-Boot HID touchpad
//! attached over USB delivers PointerEvents to the global input
//! ring. Boot-only HID Mouse devices keep using `hid::mouse` (3-byte
//! Boot report); this module covers the modern PTP shape with
//! multi-finger contacts, mechanical button, and resolution metadata.
//!
//! References (public, non-GPL only):
//! - **HID Class Specification 1.11** (USB-IF, June 2001) §7.1.1
//!   GET_DESCRIPTOR(REPORT) class request encoding.
//!   <https://www.usb.org/document-library/device-class-definition-hid-111>
//! - **HID Usage Tables 1.4** (USB-IF, March 2022) §16 Digitizers,
//!   in particular the Touchpad usage page subset (Tip Switch,
//!   Contact ID, X/Y, In Range, Confidence).
//!   <https://www.usb.org/document-library/hid-usage-tables-14>
//! - **Microsoft Precision Touchpad implementation guide** (public
//!   docs.microsoft.com), drives the device-mode (`Mode Feature
//!   Report`) byte layout this driver writes once at attach.
//!   <https://learn.microsoft.com/en-us/windows-hardware/design/component-guidelines/touchpad-required-hid-top-level-collections>
//!
//! No GPL/BSD source code (Linux, FreeBSD, NetBSD, U-Boot) consulted.
//!
//! ## Wire model
//!
//! 1. Match the device's HID interface (class 0x03) — any subclass /
//!    protocol; we don't require Boot Mouse (proto=2) here.
//! 2. Parse the device's HID Descriptor (type 0x21) at the interface
//!    descriptor's tail to learn the Report Descriptor length.
//! 3. Issue `GET_DESCRIPTOR(0x22, length)` (class request, recipient
//!    Interface) to fetch the raw Report Descriptor.
//! 4. Parse it with `narf_hid::descriptor::parse` then look for a PTP
//!    profile via `narf_hid::ptp::detect`.
//! 5. If matched: run the MT feature get/set (issue #2801) —
//!    fetch ContactMax / Button Type / the Win8 blob, then apply
//!    the modes (`mt_set_modes`, NORMAL + ALL), which includes
//!    the Mode Feature Report write (mode byte = 3 → "Mouse and
//!    Touch" Microsoft mode) so the device emits PTP-format
//!    reports instead of falling back to Boot Mouse on attach.
//!    5b. Attach the MT class driver (`MtDevice::attach`, class Win8)
//!    and register it (issue #2799); `pump_all` routes each decoded
//!    report through `MtDevice::pump_ptp` as well as the
//!    relative-motion emit, so the class slot table + NSMU sweep
//!    run on the live path. The evdev node gets the same report
//!    through the MT evdev pump
//!    (`i2c_hid_touch::pump_ptp_report_to_evdev`, issue #2809),
//!    so userspace sees the full slot-protocol-B MT frame — not
//!    just the first contact the relative feed carries.
//! 6. SET_CONFIGURATION + arm the interrupt-IN endpoint, same as the
//!    Boot HID path.

extern crate alloc;
use narf_lib::tcb_arena::TcbArc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_hid::descriptor::{self, ReportDescriptor};
use narf_hid::ptp::{self, DecodedReport, PtpProfile};
use narf_input::{
    evdev::{dispatch_rel_to_node, rel, DeviceCaps, DeviceId, DeviceNode, ROUTER},
    push_global, InputEvent, PointerButtons, PointerEvent,
};
use narf_input_driver::hid_mt_features::{
    feature_mapping, mode, set_modes, LatencyMode, MtFeatureError, MtFeatureIo, MtFeatureValues,
    MtModeArgs, ReportMode,
};
use narf_input_driver::hid_multitouch::{self, MtClass, MtDevice};
use narf_input_driver::i2c_hid_touch::{self, PtpPumpState};
use narf_lib::sync::IrqSafeSpinLock;

use crate::hid::identity::{apply_identity, resolve_usb_identity, BindTopology};
use crate::hid::pump_gate::PumpGate;
use crate::hid::HidError;
use crate::xhci::{EndpointConfig, EndpointKind, Xhci};

/// HID class triple constants (USB 2.0 §9.6.5 + HID 1.11 §4).
pub const HID_INTERFACE_CLASS: u8 = 0x03;
/// HID Descriptor Type — appears INSIDE a HID interface block,
/// not at the top of the configuration tree (HID 1.11 §6.2.1).
pub const HID_DESC_TYPE_HID: u8 = 0x21;
/// Report Descriptor — fetched via GET_DESCRIPTOR with this in the
/// high byte of wValue (HID 1.11 §7.1.1).
pub const HID_DESC_TYPE_REPORT: u8 = 0x22;

/// Class-specific request codes (HID 1.11 §7.2).
pub const HID_REQ_GET_REPORT: u8 = 0x01;
pub const HID_REQ_SET_REPORT: u8 = 0x09;

/// Per-poll buffer size for an interrupt-IN read off a PTP touchpad.
/// PTP reports run 14..64 bytes for typical contact counts (5
/// fingers); cap at 128 to give room for vendor-extended reports
/// (digitizer pen pressure, hover, scan-time padding) without
/// burning extra DMA per device. Buffer is reused across polls.
pub const PTP_REPORT_BUF_BYTES: usize = 128;

/// `bmRequestType` values (USB 2.0 §9.3, table 9-2).
pub const RT_DEV_TO_HOST_STD_IFACE: u8 = 0x81;
pub const RT_HOST_TO_DEV_CLASS_IFACE: u8 = 0x21;
/// Device-to-host, class, interface — the `GET_REPORT` direction.
pub const RT_DEV_TO_HOST_CLASS_IFACE: u8 = 0xA1;

/// `MtFeatureIo` over the xHCI control transfers (issue #2801):
/// `GET_REPORT` / `SET_REPORT` (Feature) on this touchpad's
/// interface, the USB half of Linux's `hid_hw_raw_request`.
struct XhciFeatureIo<'a> {
    xhci: &'a Xhci,
    slot: u8,
    iface: u8,
}

/// What a SET_REPORT sends for report `report_id`: a numbered report starts
/// with its id (`usbhid_set_raw_report`).
fn set_report_data(report_id: u8, body: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(body.len() + 1);
    if report_id != 0 {
        data.push(report_id);
    }
    data.extend_from_slice(body);
    data
}

#[async_trait]
impl MtFeatureIo for XhciFeatureIo<'_> {
    async fn get_feature(&self, report_id: u8, buf: &mut [u8]) -> Result<usize, MtFeatureError> {
        // `control_in` requires `out.len() == w_length`; the
        // device returns the report ID first for numbered reports.
        self.xhci
            .control_in(
                self.slot,
                RT_DEV_TO_HOST_CLASS_IFACE,
                HID_REQ_GET_REPORT,
                (3u16 << 8) | u16::from(report_id),
                u16::from(self.iface),
                buf,
            )
            .await
            .map_err(|_| MtFeatureError::Io)
    }

    async fn set_feature(&self, report_id: u8, body: &[u8]) -> Result<(), MtFeatureError> {
        self.xhci
            .control_out(
                self.slot,
                RT_HOST_TO_DEV_CLASS_IFACE,
                HID_REQ_SET_REPORT,
                // wValue = (report-type << 8) | report-id. Feature = 3.
                (3u16 << 8) | u16::from(report_id),
                u16::from(self.iface),
                &set_report_data(report_id, body),
            )
            .await
            .map_err(|_| MtFeatureError::Io)?;
        Ok(())
    }
}

/// What suspend and resume send to a pad: the Feature reports, and the
/// `SET_IDLE` of `mt_resume`.
#[async_trait]
trait PadPmIo: MtFeatureIo {
    /// `SET_IDLE(0, 0)` (Linux `hid_hw_idle(hdev, 0, 0, HID_REQ_SET_IDLE)`).
    async fn set_idle(&self) -> Result<(), MtFeatureError>;
}

#[async_trait]
impl PadPmIo for XhciFeatureIo<'_> {
    async fn set_idle(&self) -> Result<(), MtFeatureError> {
        self.xhci
            .control_out(
                self.slot,
                RT_HOST_TO_DEV_CLASS_IFACE,
                crate::hid::HID_REQ_SET_IDLE,
                0,
                u16::from(self.iface),
                &[],
            )
            .await
            .map_err(|_| MtFeatureError::Io)?;
        Ok(())
    }
}

/// Linux `mt_set_modes` for a bound touchpad.
async fn write_pad_modes<I: MtFeatureIo + ?Sized>(
    io: &I,
    parsed: &ReportDescriptor,
    latency: LatencyMode,
    report_mode: ReportMode,
) -> Result<(), MtFeatureError> {
    let args = MtModeArgs {
        input_mode: mode::TOUCHPAD,
        class_max: None,
        force_get_feature: false,
        latency,
        report_mode,
    };
    set_modes(parsed, io, &args).await.map(|_| ())
}

/// Probe-time MT feature get/set (issue #2801): fetch the wire
/// values, then apply the modes (NORMAL + ALL). Non-fatal — a
/// device that will not answer `GET_FEATURE` still gets its mode
/// byte from the zeroed-body fallback inside `set_modes`, and a
/// failed SET is logged while the bind continues.
async fn apply_mt_feature_modes(
    io: &XhciFeatureIo<'_>,
    parsed: &ReportDescriptor,
) -> MtFeatureValues {
    use core::fmt::Write as _;
    let features = feature_mapping(parsed, io).await;
    let args = MtModeArgs {
        input_mode: mode::TOUCHPAD,
        class_max: None,
        force_get_feature: false,
        latency: LatencyMode::Normal,
        report_mode: ReportMode::ALL,
    };
    match set_modes(parsed, io, &args).await {
        Ok(written) => {
            let _ = writeln!(
                narf_console::Writer,
                "  usb-hid-touchpad: MT modes set (max_contacts wire={:?}, button_type={:?}, win8_blob={}, reports={:?})",
                features.wire_max_contacts,
                features.button_type,
                features.win8_blob_fetched,
                written,
            );
        }
        Err(_) => {
            let _ = writeln!(
                narf_console::Writer,
                "  usb-hid-touchpad: MT mode-set failed; device may stay in its firmware-default mode",
            );
        }
    }
    features
}

/// One bound PTP touchpad. Held in the global [`TOUCHPADS`]
/// registry; the supervisor's pump cycle drains reports off each.
#[derive(Debug)]
pub struct PtpTouchpad {
    pub slot_id: u8,
    /// DCI of the interrupt-IN endpoint that carries reports.
    pub interrupt_in_dci: u8,
    pub interface_num: u8,
    /// Hub context — (parent hub slot id, downstream
    /// port) — when the touchpad sits behind a hub; `None` on
    /// a root port, whose ports are never idle-suspended. The
    /// pump feeds `attach::mark_port_activity` with it whenever
    /// a report completes, so an in-use touchpad's port never
    /// idle-suspends mid-gesture (#840).
    pub hub_port: Option<(u8, u8)>,
    /// Cached profile — the report-byte → field mapping derived
    /// from the device's Report Descriptor.
    pub profile: PtpProfile,
    /// MT class driver bound at probe (issue #2799). `None` when
    /// `attach` rejected the descriptor — the relative-motion path
    /// below still serves the device. `Some` while bound; the
    /// pump routes each decoded report through `pump_ptp` so the
    /// class slot table + NSMU sweep run on the live path.
    pub mt: Option<Arc<MtDevice>>,
    /// Per-device evdev MT-pump state (issue #2809): wire
    /// contact-id → MT slot allocation plus the Scan-Time frame
    /// accumulator for the evdev node. `pump_all` feeds every
    /// decoded report through
    /// `i2c_hid_touch::pump_ptp_report_to_evdev` under this lock,
    /// so the evdev node carries the full slot-protocol-B frame
    /// Linux `hid-multitouch` emits — every contact, not just the
    /// first one the relative feed below tracks.
    ptp_evdev: IrqSafeSpinLock<PtpPumpState>,
    /// Last seen primary contact's absolute position. Used to emit
    /// relative motion. `None` until the first in-range contact.
    last_xy: IrqSafeSpinLock<Option<(i32, i32)>>,
    /// Last seen mechanical button state, for press/release diff.
    /// Last PointerButtons bits (LEFT = Button1|Button2,
    /// RIGHT = Button3; issue #2804).
    last_button: IrqSafeSpinLock<u8>,
    /// Transport-error recovery policy (issue #2806,
    /// `hid_mt_transport_recovery`): consecutive-error
    /// streak + fault count driving release/re-arm/unbind.
    recovery: IrqSafeSpinLock<narf_input_driver::hid_mt_transport_recovery::TransportRecovery>,
    /// Keeps the pump away during system sleep.
    gate: PumpGate,
    /// The parsed report descriptor: suspend and resume find the mode
    /// reports in it, as Linux `mt_set_modes` walks `hdev`'s feature
    /// reports each time.
    parsed: ReportDescriptor,
    /// evdev ROUTER device id — for unregister on detach.
    pub(crate) evdev_id: DeviceId,
    /// evdev DeviceNode — pointer events dispatched here.
    pub(crate) evdev_node: Arc<DeviceNode>,
}

/// Bound touchpads, one registry per xHCI controller. Populated by
/// [`try_bind_touchpad_already_addressed`]; consumed by [`pump_all`].
static TOUCHPADS: crate::xhci::PerController<Vec<Arc<PtpTouchpad>>> = crate::per_controller_vec!();

/// Locate the HID interface in a configuration descriptor and return
/// `(interface_num, hid_descriptor_offset, interrupt_in_endpoint)`.
/// Returns the FIRST HID interface that has an interrupt-IN endpoint
/// — devices with multiple HID interfaces (e.g., touchpad +
/// keyboard combo) get re-attempted on the other interface in a
/// follow-up cycle (not yet implemented; today the first match
/// wins).
pub fn find_hid_interface(cfg: &[u8]) -> Option<(u8, usize, EndpointConfig)> {
    let mut i = 0usize;
    let mut iface_num: Option<u8> = None;
    let mut hid_desc_off: Option<usize> = None;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let dtype = cfg[i + 1];
        match dtype {
            // Interface Descriptor.
            4 if len >= 9 => {
                if cfg[i + 5] == HID_INTERFACE_CLASS {
                    iface_num = Some(cfg[i + 2]);
                    hid_desc_off = None;
                } else {
                    iface_num = None;
                }
            }
            HID_DESC_TYPE_HID if iface_num.is_some() => {
                hid_desc_off = Some(i);
            }
            // Endpoint Descriptor (USB 2.0 §9.6.6).
            5 if len >= 7 && iface_num.is_some() => {
                let ep_addr = cfg[i + 2];
                let attr = cfg[i + 3];
                let mps = u16::from_le_bytes([cfg[i + 4], cfg[i + 5]]);
                let xfer_t = attr & 0x03;
                let is_in = ep_addr & 0x80 != 0;
                if xfer_t == 3 && is_in {
                    if let (Some(num), Some(off)) = (iface_num, hid_desc_off) {
                        return Some((
                            num,
                            off,
                            EndpointConfig {
                                ep_addr,
                                max_packet: mps,
                                kind: EndpointKind::InterruptIn,
                                interval: cfg[i + 6],

                                companion: None,
                            },
                        ));
                    }
                }
            }
            _ => {}
        }
        i += len;
    }
    None
}

/// Decode the Report Descriptor length out of a HID Descriptor block
/// (HID 1.11 §6.2.1 table 6-2). The block layout is:
///   +0 bLength (≥9), +1 bDescriptorType (=0x21), +2..3 bcdHID,
///   +4 bCountryCode, +5 bNumDescriptors,
///   +6 bDescriptorType[0] (=0x22 for Report), +7..8 wDescriptorLength[0].
/// Returns `Some(report_len)` when a Report subordinate is present.
pub fn report_descriptor_length(cfg: &[u8], hid_desc_off: usize) -> Option<u16> {
    if hid_desc_off + 9 > cfg.len() {
        return None;
    }
    let block = &cfg[hid_desc_off..];
    if block[1] != HID_DESC_TYPE_HID || block[0] < 9 {
        return None;
    }
    if block[6] != HID_DESC_TYPE_REPORT {
        return None;
    }
    Some(u16::from_le_bytes([block[7], block[8]]))
}

/// Attach the MT class driver to a parsed PTP descriptor (issue
/// #2799): Linux `mt_probe` binds the class driver at probe and
/// every report flows through `mt_report`. Class is the generic
/// Win8 PTP class — USB carries no VID/PID class table in-tree
/// (same gap as the i2c side; the full table is a separate
/// issue), and a generic Precision Touchpad is a Win8 device.
/// `features` carries the probe-time `GET_FEATURE` values (issue
/// #2801). Returns `None` when the descriptor has no MT shape;
/// the bind proceeds with the relative-motion path alone.
pub fn attach_mt_device(
    parsed: &ReportDescriptor,
    features: &MtFeatureValues,
) -> Option<Arc<MtDevice>> {
    let dev = MtDevice::attach(parsed, MtClass::Win8, features)?;
    hid_multitouch::register_device(dev.clone());
    Some(dev)
}

/// Caller-side post-address PTP touchpad bind: GET_DESCRIPTOR(REPORT)
/// + parse + ptp::detect + interrupt-IN arm + registry push. Returns
///   `Err(HidError::NotBootKeyboard)` when the device's report
///   descriptor doesn't shape like a PTP touchpad — caller's
///   cleanup_guard handles disable_slot.
pub async fn try_bind_touchpad_already_addressed(
    xhci_dev: &Xhci,
    slot_id: u8,
    interface_num: u8,
    hid_desc_off: usize,
    cfg: &[u8],
    ep: EndpointConfig,
    topo: BindTopology,
) -> Result<(), HidError> {
    let report_len = report_descriptor_length(cfg, hid_desc_off).ok_or(HidError::NoInterruptIn)?;
    if report_len == 0 || report_len > 4096 {
        return Err(HidError::NoInterruptIn);
    }
    let mut blob = alloc::vec![0u8; report_len as usize];
    let _ = xhci_dev
        .control_in(
            slot_id,
            RT_DEV_TO_HOST_STD_IFACE,
            crate::xhci::USB_REQ_GET_DESCRIPTOR,
            (HID_DESC_TYPE_REPORT as u16) << 8,
            interface_num as u16,
            &mut blob,
        )
        .await
        .map_err(HidError::Xhci)?;

    // Descriptor fixups before parse (issue #2800, Linux
    // `mt_fix_const_fields` runs for every MT device): the
    // generic const-Contact-ID fix applies here; the
    // VID/PID-keyed patches need the device identity, which
    // this bind resolves later, so they are not forced.
    let _fixup_report = narf_input_driver::hid_mt_descriptor_fixup::apply_fixups(
        &mut blob,
        narf_input_driver::hid_mt_descriptor_fixup::fixups_for(0, 0),
    );
    let parsed: ReportDescriptor = descriptor::parse(&blob).map_err(|_| HidError::NoInterruptIn)?;
    let profile = ptp::detect(&parsed).ok_or(HidError::NoInterruptIn)?;

    // Configure xHC-side endpoint context.
    xhci_dev
        .configure_endpoints(slot_id, &[ep])
        .await
        .map_err(HidError::Xhci)?;

    // SET_CONFIGURATION before any class request (USB 2.0 §9.4.7) —
    // a HID touchpad held in Address state will STALL SET_REPORT.
    // Walk for the first Configuration Descriptor's bConfigurationValue
    // (offset +5 of the 9-byte cfg-descriptor header).
    if cfg.len() < 9 || cfg[1] != 2 {
        return Err(HidError::NoInterruptIn);
    }
    let cfg_value = cfg[5];
    xhci_dev
        .control_out(
            slot_id,
            0x00,
            crate::hid::STD_REQ_SET_CONFIGURATION,
            cfg_value as u16,
            0,
            &[],
        )
        .await
        .map_err(HidError::Xhci)?;

    // SET_PROTOCOL(Report) — HID §7.2.6.
    //
    // Synaptics / Elan / most Precision Touchpads advertise the Boot
    // interface (bInterfaceSubClass=1, bInterfaceProtocol=2) for BIOS
    // compat AND ship powered-up in Boot Mouse protocol. Without an
    // explicit SET_PROTOCOL(REPORT=1) the device keeps emitting 3-byte
    // boot-mouse reports — and `ptp::decode_input` rejects every report
    // because `report[0]` won't match the descriptor-walked input
    // report-id. The Feature SET_REPORT below would succeed but be
    // ignored: silent enumeration failure, no PTP events ever surface.
    // Linux usbhid does this implicitly at attach for non-boot ifaces;
    // we do it explicitly here. Reference: Linux `drivers/hid/usbhid/
    // usbhid.c:usbhid_start_interrupt_in_default`.
    xhci_dev
        .control_out(
            slot_id,
            RT_HOST_TO_DEV_CLASS_IFACE,
            crate::hid::HID_REQ_SET_PROTOCOL,
            crate::hid::HID_REPORT_PROTOCOL,
            interface_num as u16,
            &[],
        )
        .await
        .map_err(HidError::Xhci)?;

    // SET_IDLE(0, 0) — "report on state change only". Some Synaptics
    // firmware silently suppresses reports until SET_IDLE has been
    // issued at least once. Failure is non-fatal (devices that don't
    // implement it STALL; SET_PROTOCOL above was the load-bearing
    // call). Mirrors `BootKeyboard::attach`.
    let _ = xhci_dev
        .control_out(
            slot_id,
            RT_HOST_TO_DEV_CLASS_IFACE,
            crate::hid::HID_REQ_SET_IDLE,
            0,
            interface_num as u16,
            &[],
        )
        .await;

    // MT feature get/set at probe (issue #2801): fetch the wire
    // values, then apply the modes — including the Microsoft PTP
    // "Mouse + Touch" mode write (mode byte 3) that replaces the
    // old mode-only SET_REPORT below. SET_PROTOCOL(REPORT) above
    // must precede it: the Feature SET_REPORT would succeed but
    // be ignored on a device still in Boot Mouse protocol.
    // Failure is non-fatal (some devices STALL the request and
    // fall back to their default mode); the worst case is the
    // device reverts to Boot Mouse semantics. System suspend and
    // resume write the modes again (`TouchpadSystemPm`).
    let io = XhciFeatureIo {
        xhci: xhci_dev,
        slot: slot_id,
        iface: interface_num,
    };
    let mt_features = apply_mt_feature_modes(&io, &parsed).await;

    // MT class driver attach (issue #2799). Non-fatal: a
    // descriptor `ptp::detect` accepted but `attach` rejects
    // keeps the relative-motion bind below.
    let mt = attach_mt_device(&parsed, &mt_features);

    let interrupt_in_ep = ep.ep_addr & 0x0F;
    let dci = (interrupt_in_ep * 2) + 1;
    // Arm one Normal TRB so the controller starts polling the device
    // — same pattern as `BootKeyboard::attach`. Buffer size is the
    // descriptor's max-input-report length (typical PTP report is
    // 14..64 bytes).
    let buf_len = PTP_REPORT_BUF_BYTES;
    xhci_dev
        .arm_interrupt_in(slot_id, dci, buf_len as u32)
        .map_err(HidError::Xhci)?;

    // Register with the evdev ROUTER as a relative-motion pointer device
    // with the full MT frame (issue #2809). The PTP driver emits
    // relative (dx, dy) via the first-contact diff, so REL_X/REL_Y
    // stays advertised for the in-kernel cursor feed — mirrors
    // i8042_mouse.rs::init(). Identity (#874) is best-effort: on
    // descriptor-fetch failure the synthetic caps below stand and
    // the bind proceeds. On top of the REL base, `build_ptp_caps`
    // layers the slot-protocol-B MT axes (ABS_MT_SLOT /
    // TRACKING_ID / POSITION_X/Y), BTN_TOUCH, the clickpad button
    // and the POINTER + BUTTONPAD props — the same node shape the
    // i2c-HID PTP bind builds — so userspace (libinput) sees every
    // contact, matching Linux `hid-multitouch`
    // (`mt_touch_input_configured`: `input_mt_init_slots` +
    // `INPUT_MT_POINTER`, buttonpad prop for clickpads).
    // The MT class driver (issue #2799) also receives each report
    // (`pump_ptp` in `pump_all`) as slot-B `TouchEvent`s on the
    // global ring, and the evdev MT pump (`pump_ptp_report_to_evdev`
    // in `pump_all`) publishes the same frame to this node.
    let mut caps = DeviceCaps::new();
    caps.add_rel(rel::REL_X);
    caps.add_rel(rel::REL_Y);
    if let Some(id) = resolve_usb_identity(
        xhci_dev,
        slot_id,
        topo.port,
        topo.hub_port,
        "USB HID Touchpad",
    )
    .await
    {
        apply_identity(&mut caps, &id);
    }
    let mut caps = i2c_hid_touch::build_ptp_caps(&profile, &caps, mt_features.button_type);
    // Win8 hovers: declare the ABS_MT_DISTANCE axis the evdev MT
    // pump reports per slot (issue #2803).
    i2c_hid_touch::add_mt_distance_axis(&mut caps);
    let (evdev_id, evdev_node) = ROUTER.register_device(caps);
    // Read before `profile` moves into the struct below.
    let contacts_max = profile.contacts_max;

    let pad = Arc::new(PtpTouchpad {
        slot_id,
        interrupt_in_dci: dci,
        interface_num,
        hub_port: topo.hub_port,
        profile,
        mt,
        last_xy: IrqSafeSpinLock::new(None),
        last_button: IrqSafeSpinLock::new(0),
        ptp_evdev: IrqSafeSpinLock::new(PtpPumpState::new(
            contacts_max,
            hid_multitouch::lookup_class(MtClass::Win8).quirks,
        )),
        recovery: IrqSafeSpinLock::new(
            narf_input_driver::hid_mt_transport_recovery::TransportRecovery::new(),
        ),
        gate: PumpGate::new(),
        parsed,
        evdev_id,
        evdev_node,
    });
    TOUCHPADS.of(xhci_dev.id()).lock().push(pad);
    super::raw::publish(xhci_dev, slot_id, interface_num).await;
    Ok(())
}

/// Consecutive transport errors before a USB touchpad
/// binding is given up (issue #2806).
pub const TRANSPORT_ERROR_LIMIT: u32 = 3;

/// What the pump does after a transport error (issue
/// #2806): Linux relies on hid-core transport recovery
/// plus `mt_reset_resume`; NARF's pump silently broke its
/// loop, leaving the binding registered with held
/// contacts. Re-arm for transient errors, escalate to
/// release-and-unregister at the cap so a dead endpoint
/// cannot leave ghost fingers bound forever.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransportErrorAction {
    Rearm,
    ReleaseAndUnregister,
}

/// Decide the recovery action for the `consecutive`-th
/// transport error in a row (1-based; a successful report
/// resets the count).
pub fn transport_error_action(consecutive: u32) -> TransportErrorAction {
    if consecutive >= TRANSPORT_ERROR_LIMIT {
        TransportErrorAction::ReleaseAndUnregister
    } else {
        TransportErrorAction::Rearm
    }
}

/// Unregister a touchpad's evdev DeviceNode from the ROUTER.
/// Call when the device is detached / unplugged. Held contacts
/// are released first (issue #2806, Linux `mt_remove` ->
/// `mt_release_contacts`): controller recovery and detach must
/// not leave ghost fingers or a stuck button in userspace, and
/// the MT class device's slots are freed the same way.
pub fn unregister_touchpad_evdev(controller: u8, slot_id: u8) {
    let mut g = TOUCHPADS.of(controller).lock();
    if let Some(pos) = g.iter().position(|p| p.slot_id == slot_id) {
        let pad = g.remove(pos);
        drop(g);
        pad.release_contacts();
        ROUTER.unregister_device(pad.evdev_id);
    }
}

/// Whether a touchpad is bound on `slot_id`.
pub(crate) fn is_bound(controller: u8, slot_id: u8) -> bool {
    let pads = TOUCHPADS.of(controller).lock();
    pads.iter().any(|p| p.slot_id == slot_id)
}

/// `hid_reset_resume` for the touchpad `dev`, up to its modes, which
/// [`TouchpadSystemPm`] writes. False if the pad cannot go on.
pub(crate) async fn reset_resume(xhci_dev: &Xhci, dev: &crate::usbdev::UsbDev, cfg: &[u8]) -> bool {
    let pad = {
        let pads = TOUCHPADS.of(xhci_dev.id()).lock();
        pads.iter().find(|p| p.slot_id == dev.slot).cloned()
    };
    let Some(pad) = pad else {
        return false;
    };
    // `mt_reset_resume`: the pad forgot its fingers.
    pad.release_contacts();
    crate::hid::raw::restart_published(dev, cfg, pad.interface_num)
        .await
        .is_some()
        && xhci_dev
            .arm_interrupt_in(dev.slot, pad.interrupt_in_dci, PTP_REPORT_BUF_BYTES as u32)
            .is_ok()
}

/// Unregister every touchpad bound on `controller`, but those in the slots
/// `keep` stay. Called on a controller recovery epoch change.
pub fn unregister_all_touchpads(controller: u8, keep: &[u8]) {
    let slots: alloc::vec::Vec<u8> = TOUCHPADS
        .of(controller)
        .lock()
        .iter()
        .map(|p| p.slot_id)
        .filter(|slot| !keep.contains(slot))
        .collect();
    for slot in slots {
        unregister_touchpad_evdev(controller, slot);
    }
}

impl PtpTouchpad {
    /// Lift every contact and the button (Linux `mt_release_contacts`).
    fn release_contacts(&self) {
        self.ptp_evdev.lock().release_all(&self.evdev_node);
        if let Some(mt) = &self.mt {
            mt.release_contacts();
        }
        *self.last_xy.lock() = None;
        *self.last_button.lock() = 0;
    }
}

/// Put one pad to sleep (Linux `mt_suspend`): high latency, and no reports
/// at all unless the pad may wake the machine. A finger still down is
/// lifted first, since its lift is not reported any more.
async fn suspend_pad<I: PadPmIo + ?Sized>(pad: &PtpTouchpad, io: &I) -> Result<(), MtFeatureError> {
    use narf_input_driver::hid_mt_usb_suspend::{
        plan_mt_suspend, MtPowerInputs, MtSuspendFlavour, MT_QUIRK_DISABLE_WAKEUP,
    };
    let held = pad.last_xy.lock().is_some() || *pad.last_button.lock() != 0;
    // The class table and the suspend plan number their quirks differently.
    let mut quirks = 0u32;
    if hid_multitouch::lookup_class(MtClass::Win8)
        .quirks
        .contains(hid_multitouch::MtQuirks::DISABLE_WAKEUP)
    {
        quirks |= MT_QUIRK_DISABLE_WAKEUP;
    }
    let plan = plan_mt_suspend(MtPowerInputs {
        quirks,
        flavour: MtSuspendFlavour::System,
        // No touchpad is a wake source here (`hid_hw_may_wakeup`).
        wake_requested: false,
        wake_capable: false,
        live_contacts: u32::from(held),
        low_latency: true,
    });
    if plan.release_contacts {
        pad.release_contacts();
    }
    let reports = if plan.arm_wake {
        ReportMode::ALL
    } else {
        ReportMode::NONE
    };
    write_pad_modes(io, &pad.parsed, LatencyMode::High, reports).await
}

/// Wake one pad: Linux `mt_resume`, or `mt_reset_resume` for a pad that was
/// reset (see [`usb_resume_action`]).
async fn resume_pad<I: PadPmIo + ?Sized>(
    pad: &PtpTouchpad,
    io: &I,
    reset_resume: bool,
) -> Result<(), MtFeatureError> {
    match usb_resume_action(reset_resume) {
        UsbResumeAction::ReleaseAndReapplyMode => pad.release_contacts(),
        // Some pads need it on resume and the others accept or stall it, so
        // the answer is not looked at, as in Linux.
        UsbResumeAction::IdleAndReapplyMode => {
            let _ = io.set_idle().await;
        }
    }
    write_pad_modes(io, &pad.parsed, LatencyMode::Normal, ReportMode::ALL).await
}

/// Suspend or resume every pad bound on `xhci_dev`; returns how many
/// refused.
async fn power_touchpads(xhci_dev: &Xhci, suspend: bool) -> usize {
    let pads: Vec<Arc<PtpTouchpad>> = TOUCHPADS.of(xhci_dev.id()).lock().clone();
    let mut failed = 0;
    for pad in &pads {
        let io = XhciFeatureIo {
            xhci: xhci_dev,
            slot: pad.slot_id,
            iface: pad.interface_num,
        };
        // The pump stays away from before the first suspend report until
        // after the last resume one, so nothing is delivered from a pad whose
        // contacts were lifted for the sleep.
        let done = if suspend {
            pad.gate.hold(PumpGate::SLEEP);
            suspend_pad(pad, &io).await
        } else {
            // The rest of `mt_reset_resume` is the same (`reset_resume`).
            let done = resume_pad(pad, &io, false).await;
            pad.gate.release(PumpGate::SLEEP);
            done
        };
        failed += usize::from(done.is_err());
    }
    failed
}

/// System suspend and resume of the USB touchpads: Precision Touchpads
/// (Linux `hid-multitouch`) and RMI4 ones (`hid-rmi`). The Wacom tablets
/// (`wacom`) have a resume alone. Prepare runs before
/// the controllers halt, resume after they run again.
struct TouchpadSystemPm;

impl TouchpadSystemPm {
    async fn run(suspend: bool) {
        use core::fmt::Write as _;
        for xhci in crate::xhci::controllers() {
            let mut failed = power_touchpads(xhci.as_ref(), suspend).await;
            failed += if suspend {
                crate::hid::rmi_elan::suspend_touchpads(xhci.id()).await
            } else {
                crate::hid::rmi_elan::resume_touchpads(xhci.id()).await
                    + crate::hid::wacom::resume_tablets(xhci.as_ref()).await
            };
            if failed > 0 {
                let _ = writeln!(
                    narf_console::Writer,
                    "  usb-hid-touchpad: controller {}: {} touchpad(s) or tablet(s) refused the {} reports",
                    xhci.id(),
                    failed,
                    if suspend { "suspend" } else { "resume" },
                );
            }
        }
    }
}

impl narf_power::system_pm::AsyncSystemPm for TouchpadSystemPm {
    // A pad that refuses a report does not stop the transition: Linux
    // `mt_suspend` and `mt_resume` return 0 whatever the reports did.
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            Self::run(true).await;
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async {
            Self::run(false).await;
            Ok(())
        })
    }
}

/// Register the touchpads' system-PM hook. Called once from the USB crate's
/// Stage::Subsys initcalls; registration is idempotent on the hook name.
pub fn register_pm() {
    narf_power::system_pm::register_async_system_pm(
        "usb-hid-touchpad",
        TcbArc::new(TouchpadSystemPm),
    );
}

/// Hub contexts of all live touchpad bindings (root-attached
/// bindings omitted). Aggregated by `hid::hub_ports` for the
/// supervisor's HID wake step.
pub fn hub_ports(controller: u8) -> alloc::vec::Vec<(u8, u8)> {
    let g = TOUCHPADS.of(controller).lock();
    g.iter().filter_map(|p| p.hub_port).collect()
}

/// Drain reports from every bound touchpad. Each successful poll
/// drives `ptp::decode_input` over the report bytes and pushes a
/// `PointerEvent` (relative dx/dy + button state, first contact
/// only — see `emit_events`) onto the global input ring, the full
/// MT frame as slot-B `TouchEvent`s via the class driver, and the
/// same frame as slot-protocol-B to the evdev node (issue #2809).
/// The relative feed stays first-contact-only by design: the
/// cursor is a single pointer, and multi-finger state reaches
/// every consumer through the MT streams, not the REL one.
pub fn pump_all(xhci_dev: &Xhci) -> usize {
    let pads: Vec<Arc<PtpTouchpad>> = {
        let g = TOUCHPADS.of(xhci_dev.id()).lock();
        g.clone()
    };
    let mut total = 0usize;
    for pad in &pads {
        let Some(_pass) = pad.gate.enter() else {
            continue;
        };
        let mut buf = alloc::vec![0u8; PTP_REPORT_BUF_BYTES];
        let mut reports = 0usize;
        loop {
            match xhci_dev.poll_interrupt_in(pad.slot_id, pad.interrupt_in_dci, &mut buf) {
                Ok(Some(n)) => {
                    reports += 1;
                    pad.recovery.lock().on_clean_frame();
                    super::raw::tee(xhci_dev.id(), pad.slot_id, &buf[..n.min(buf.len())]);
                    if let Ok(decoded) = ptp::decode_input(&pad.profile, &buf) {
                        // MT class driver (issue #2799): the decoded
                        // report flows through `mt_report` — slot-B
                        // `TouchEvent`s on the global ring, with the
                        // class slot table + NSMU sweep. The
                        // relative-motion emit below stays: the
                        // class driver emits no relative motion and
                        // no evdev REL events, so it cannot drive
                        // the cursor or the REL node.
                        if let Some(mt) = &pad.mt {
                            mt.pump_ptp(&decoded);
                        }
                        // MT evdev frame (issue #2809): the same
                        // decoded report flows through the evdev MT
                        // pump — every contact as slot-protocol-B
                        // on the evdev node, with Scan-Time frame
                        // assembly (Linux `mt_touch_report`). This
                        // is what the REL-only node dropped: the
                        // second and later fingers never reached
                        // userspace. Independent of the class
                        // driver above, like the i2c-HID pump.
                        {
                            let mut st = pad.ptp_evdev.lock();
                            i2c_hid_touch::pump_ptp_report_to_evdev(
                                &pad.profile,
                                &mut st,
                                &pad.evdev_node,
                                &decoded,
                            );
                        }
                        total += emit_events(pad, decoded);
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    // Transport error (issue #2806): the pump
                    // used to break silently, leaving held
                    // contacts bound forever. Execute the
                    // merged recovery plan: release live
                    // state, re-arm the endpoint for transient
                    // errors, and release+unregister once the
                    // consecutive-error budget is spent (the
                    // local TRANSPORT_ERROR_LIMIT ladder and
                    // the plan's unbind agree at the cap).
                    use narf_input_driver::hid_mt_transport_recovery::{LiveState, TransportFault};
                    let held = pad.last_xy.lock().is_some() || *pad.last_button.lock() != 0;
                    let plan = pad.recovery.lock().on_fault(
                        TransportFault::TransferError,
                        LiveState {
                            live_slots: if held { 1 } else { 0 },
                            buttons: *pad.last_button.lock(),
                            tool_down: held,
                        },
                    );
                    if plan.release_slots != 0 || plan.release_buttons || plan.release_tool {
                        pad.ptp_evdev.lock().release_all(&pad.evdev_node);
                        if let Some(mt) = &pad.mt {
                            mt.release_contacts();
                        }
                        *pad.last_xy.lock() = None;
                        *pad.last_button.lock() = 0;
                    }
                    if plan.unbind {
                        unregister_touchpad_evdev(xhci_dev.id(), pad.slot_id);
                    } else if plan.restart_pump {
                        let _ = xhci_dev.arm_interrupt_in(
                            pad.slot_id,
                            pad.interrupt_in_dci,
                            PTP_REPORT_BUF_BYTES as u32,
                        );
                    }
                    break;
                }
            }
        }
        // Completed interrupt-IN transfers are activity on the
        // pad's hub port (#840) — feed even when a report
        // decoded to zero emitted events. No-op when
        // root-attached.
        if reports > 0 {
            if let Some((hub_slot, port)) = pad.hub_port {
                crate::attach::mark_port_activity(xhci_dev.id(), hub_slot, port);
            }
        }
    }
    total
}

/// Translate one decoded PTP report into PointerEvent(s). Returns
/// the number of events emitted. Logic:
/// - Track the FIRST in-range contact's (x, y); diff against the
///   cached last position to produce relative dx/dy.
/// - Track the mechanical button bit; flip → emit press/release with
///   the cached pointer position (dx=dy=0).
/// - All-fingers-up clears the cached position so the next contact
///   doesn't teleport.
///
/// First-contact-only is intentional, not a gap (issue #2809): the
/// in-kernel cursor is a single pointer, and the full contact set
/// reaches every consumer through the MT streams — slot-B
/// `TouchEvent`s on the global ring (`MtDevice::pump_ptp`) and the
/// slot-protocol-B frame on the evdev node
/// (`pump_ptp_report_to_evdev`). Linux `hid-multitouch` likewise
/// emits no relative pointer feed at all; the pointer is userspace's
/// job (libinput from the MT frame).
///
/// Scan Time is deliberately not consumed here: the relative feed is
/// scan-time-independent. Scan Time drives frame assembly in the MT
/// pumps (`MtDevice::pump_ptp` and `pump_ptp_report_to_evdev`,
/// mirroring Linux `mt_touch_report`'s scantime / num_received /
/// num_expected framing) — it is read from the same `DecodedReport`
/// before this function takes ownership of it.
fn emit_events(pad: &PtpTouchpad, r: DecodedReport) -> usize {
    let primary = r
        .contacts
        .iter()
        .take(r.contact_count as usize)
        .find(|c| c.in_range && c.confidence);
    let mut emitted = 0usize;

    let mut buttons = PointerButtons::from_bits_truncate(0);
    if r.button1 || r.button2 {
        buttons |= PointerButtons::LEFT;
    }
    if r.button3 {
        buttons |= PointerButtons::RIGHT;
    }

    // Pointer motion based on first-contact xy diff.
    if let Some(c) = primary {
        let mut last = pad.last_xy.lock();
        let (dx, dy) = match *last {
            Some((px, py)) => (c.x - px, c.y - py),
            None => (0, 0),
        };
        *last = Some((c.x, c.y));
        if dx != 0 || dy != 0 {
            // Legacy ring.
            push_global(InputEvent::Pointer(PointerEvent { dx, dy, buttons }));
            // evdev ROUTER — relative motion.
            dispatch_rel_to_node(&pad.evdev_node, dx, dy);
            emitted += 1;
        }
    } else {
        // No fingers down — clear the anchor so a fresh tap next
        // cycle doesn't synthesise a huge dx/dy from the old
        // position.
        *pad.last_xy.lock() = None;
    }

    // Button transition.
    {
        let mut last_btn = pad.last_button.lock();
        if *last_btn != buttons.bits() {
            *last_btn = buttons.bits();
            // Legacy ring.
            push_global(InputEvent::Pointer(PointerEvent {
                dx: 0,
                dy: 0,
                buttons,
            }));
            // evdev ROUTER — button click (dx=0 dy=0 still needs a SYN_REPORT
            // frame; dispatch_rel_to_node always appends one).
            dispatch_rel_to_node(&pad.evdev_node, 0, 0);
            emitted += 1;
        }
    }

    let _ = pad.profile.input_report_id; // silences if unused at any future cut
    emitted
}

/// Number of bound touchpads. Test + diagnostics helper.
pub fn attached_touchpad_count() -> usize {
    TOUCHPADS.each().map(|(_, pads)| pads.lock().len()).sum()
}

// ── Tests ────────────────────────────────────────────────────────────
//
// Fixtures for the MT class driver wiring (issue #2799): the bind
// path's attach helper on the canonical PTP descriptor, report
// flow through `mt_report` to the global ring, and the mode
// feature bytes the bind writes at probe. The xHCI side of the
// bind (control transfers, interrupt-IN arming) needs real
// hardware — these cover exactly the class-driver half.

#[cfg(target_arch = "x86_64")]
pub(crate) mod tests {
    use super::*;
    use narf_input::{
        __reset_global_ring_for_test, init_global_ring, pop_pointer, pop_touch, TouchState,
    };
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_usb_touchpad_mt_attach_and_pump() -> TestResult {
        // Attach: the canonical PTP blob binds the generic Win8
        // class through the same helper the bind path calls.
        hid_multitouch::__reset_registry_for_test();
        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match descriptor::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("PTP blob parse"),
        };
        let dev = match attach_mt_device(&parsed, &MtFeatureValues::default()) {
            Some(d) => d,
            None => return TestResult::Fail("attach_mt_device rejected the PTP blob"),
        };
        if dev.class != MtClass::Win8 {
            return TestResult::Fail("USB PTP attach must use the generic Win8 class");
        }
        if dev.shape != hid_multitouch::MtShape::TouchPad {
            return TestResult::Fail("USB PTP attach must bind the TouchPad shape");
        }
        if hid_multitouch::attached_device_count() != 1 {
            return TestResult::Fail("attached device missing from registry");
        }
        hid_multitouch::__reset_registry_for_test();

        // Report flow through `mt_report`: a two-contact down
        // frame reaches the global ring as slot-B TouchEvents,
        // and the lift frame releases both slots.
        init_global_ring(64);
        __reset_global_ring_for_test();
        let down = hid_multitouch::__build_ptp_decoded_for_test(
            &[(7, true, 100, 200), (9, true, 300, 400)],
            false,
        );
        if dev.pump_ptp(&down) == 0 {
            return TestResult::Fail("pump_ptp emitted nothing for the down frame");
        }
        let t1 = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected first TouchEvent"),
        };
        let t2 = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected second TouchEvent"),
        };
        if t1.state != TouchState::Down || t2.state != TouchState::Down {
            return TestResult::Fail("expected Down for both contacts");
        }
        if t1.slot != 0 || t2.slot != 1 || t1.id != 7 || t2.id != 9 {
            return TestResult::Fail("contacts must bind slots 0/1 by contact id");
        }
        let up = hid_multitouch::__build_ptp_decoded_for_test(
            &[(7, false, 100, 200), (9, false, 300, 400)],
            false,
        );
        if dev.pump_ptp(&up) == 0 {
            return TestResult::Fail("pump_ptp emitted nothing for the lift frame");
        }
        let u1 = match pop_touch() {
            Some(t) => t,
            None => return TestResult::Fail("expected first release"),
        };
        if u1.state != TouchState::Up || u1.tracking_id.is_some() {
            return TestResult::Fail("release must be Up with tracking_id None");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/touchpad",
        smoke_usb_touchpad_mt_attach_and_pump
    );

    fn numbered_feature_report_starts_with_its_id() -> TestResult {
        if set_report_data(4, &[3, 0]) != [4, 3, 0] || set_report_data(0, &[3, 0]) != [3, 0] {
            return TestResult::Fail("wrong data stage of SET_REPORT");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/touchpad",
        numbered_feature_report_starts_with_its_id
    );

    fn smoke_usb_touchpad_mode_feature_report_is_mode_3() -> TestResult {
        // The exact bytes the bind writes via SET_REPORT: leading
        // report id, then the Device Mode byte 3 ("Mouse and
        // Touch") from the canonical PTP blob.
        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match descriptor::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("PTP blob parse"),
        };
        let profile = match ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the blob"),
        };
        let report = match ptp::build_mode_feature_report(&profile, 3) {
            Some(r) => r,
            None => return TestResult::Fail("no Device Mode feature in the PTP blob"),
        };
        if report.len() < 2 || report[1] != 3 {
            return TestResult::Fail("mode byte must be 3 at body[0]");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/touchpad",
        smoke_usb_touchpad_mode_feature_report_is_mode_3
    );

    // Evdev MT frame (issue #2809): the USB evdev node must carry
    // the full slot-protocol-B frame — the second contact is exactly
    // what the old REL-only node dropped. Caps are built exactly as
    // the bind builds them (REL base + `build_ptp_caps`), and the
    // frame goes through the same evdev MT pump `pump_all` calls.
    fn smoke_usb_touchpad_evdev_mt_frame() -> TestResult {
        use narf_input::abs;
        use narf_input::btn::BTN_TOOL_DOUBLETAP;
        use narf_input::evdev::{key, prop, rel, DeviceCaps, EventType, ROUTER};

        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match descriptor::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("PTP blob parse"),
        };
        let profile = match ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the blob"),
        };

        // Caps exactly as the bind builds them: REL base + MT frame.
        let mut base = DeviceCaps::new();
        base.add_rel(rel::REL_X);
        base.add_rel(rel::REL_Y);
        let caps = i2c_hid_touch::build_ptp_caps(
            &profile,
            &base,
            narf_input_driver::hid_mt_features::ButtonType::Unknown,
        );
        if !caps.has(EventType::Rel, rel::REL_X) || !caps.has(EventType::Rel, rel::REL_Y) {
            return TestResult::Fail("USB PTP caps must keep REL_X/REL_Y for the cursor feed");
        }
        if !caps.has(EventType::Abs, abs::ABS_MT_SLOT)
            || !caps.has(EventType::Abs, abs::ABS_MT_TRACKING_ID)
            || !caps.has(EventType::Abs, abs::ABS_MT_POSITION_X)
        {
            return TestResult::Fail("USB PTP caps must carry the MT axes");
        }
        if !caps.has_prop(prop::POINTER) || !caps.has_prop(prop::BUTTONPAD) {
            return TestResult::Fail("USB PTP caps must carry POINTER+BUTTONPAD props");
        }
        let (id, node) = ROUTER.register_device(caps);
        let reader = match ROUTER.open_reader(id) {
            Some(r) => r,
            None => {
                ROUTER.unregister_device(id);
                return TestResult::Fail("could not open reader on USB PTP node");
            }
        };
        let mut state = PtpPumpState::new(
            profile.contacts_max,
            hid_multitouch::lookup_class(MtClass::Win8).quirks,
        );

        let down = hid_multitouch::__build_ptp_decoded_for_test(
            &[(7, true, 100, 200), (9, true, 300, 400)],
            true,
        );
        let n = i2c_hid_touch::__pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &down);
        if n == 0 {
            ROUTER.unregister_device(id);
            return TestResult::Fail("PTP down frame emitted no evdev events");
        }
        let mut events = Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        // Tracking ids count up from 0 (Linux `input_mt_new_trkid`); the
        // device's own contact ids (7 and 9) do not reach userspace.
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 0)
            && has(EventType::Abs, abs::ABS_MT_TRACKING_ID, 1)
            && has(EventType::Abs, abs::ABS_MT_POSITION_X, 300)
            && has(EventType::Abs, abs::ABS_X, 100)
            && has(EventType::Key, key::BTN_TOUCH, 1)
            && has(EventType::Key, key::BTN_LEFT, 1)
            && has(EventType::Key, BTN_TOOL_DOUBLETAP, 1)
            && events.iter().filter(|e| e.type_ == EventType::Syn).count() == 1;
        if !ok {
            ROUTER.unregister_device(id);
            return TestResult::Fail("USB PTP evdev frame missing second contact / click / SYN");
        }

        // Release both contacts + the clickpad button in one frame.
        let up = hid_multitouch::__build_ptp_decoded_for_test(
            &[(7, false, 100, 200), (9, false, 300, 400)],
            false,
        );
        let _ = i2c_hid_touch::__pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &up);
        let mut events = Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let has = |type_: EventType, code: u16, value: i32| {
            events
                .iter()
                .any(|e| e.type_ == type_ && e.code == code && e.value == value)
        };
        let ok = has(EventType::Abs, abs::ABS_MT_TRACKING_ID, -1)
            && has(EventType::Key, key::BTN_TOUCH, 0)
            && has(EventType::Key, key::BTN_LEFT, 0)
            && has(EventType::Key, BTN_TOOL_DOUBLETAP, 0);
        ROUTER.unregister_device(id);
        if !ok {
            return TestResult::Fail("USB PTP release frame missing tracking -1 / releases");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/touchpad",
        smoke_usb_touchpad_evdev_mt_frame
    );

    fn smoke_usb_touchpad_release_all_on_unregister() -> TestResult {
        // Issue #2806: unregistering (detach / controller
        // recovery) releases held contacts instead of leaving
        // ghost fingers on the evdev node.
        use narf_input::abs;
        use narf_input::evdev::{key, DeviceCaps, EventType, ROUTER};

        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match descriptor::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("PTP blob parse"),
        };
        let profile = match ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the blob"),
        };
        let caps = i2c_hid_touch::build_ptp_caps(
            &profile,
            &DeviceCaps::new(),
            narf_input_driver::hid_mt_features::ButtonType::Unknown,
        );
        let (id, node) = ROUTER.register_device(caps);
        let reader = match ROUTER.open_reader(id) {
            Some(r) => r,
            None => {
                ROUTER.unregister_device(id);
                return TestResult::Fail("could not open reader on USB PTP node");
            }
        };
        let mut state = PtpPumpState::new(
            profile.contacts_max,
            hid_multitouch::lookup_class(MtClass::Win8).quirks,
        );
        let down = hid_multitouch::__build_ptp_decoded_for_test(
            &[(7, true, 100, 200), (9, true, 300, 400)],
            true,
        );
        let _ = i2c_hid_touch::__pump_ptp_to_evdev_for_test(&profile, &mut state, &node, &down);
        while reader.poll_event().is_some() {}
        // The unregister path: release everything still held.
        if state.release_all(&node) != 2 {
            ROUTER.unregister_device(id);
            return TestResult::Fail("release_all must release both held contacts");
        }
        let mut events = Vec::new();
        while let Some(ev) = reader.poll_event() {
            events.push(ev);
        }
        let releases = events
            .iter()
            .filter(|e| {
                e.type_ == EventType::Abs && e.code == abs::ABS_MT_TRACKING_ID && e.value == -1
            })
            .count();
        let touch_up = events
            .iter()
            .any(|e| e.type_ == EventType::Key && e.code == key::BTN_TOUCH && e.value == 0);
        ROUTER.unregister_device(id);
        if releases != 2 || !touch_up {
            return TestResult::Fail("release_all frame missing tracking -1 / BTN_TOUCH 0");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/touchpad",
        smoke_usb_touchpad_release_all_on_unregister
    );

    // Lock-in: the relative feed is first-contact-only by design
    // (issue #2809). A two-contact frame anchors on contact 7; the
    // next frame moves both contacts, and only contact 7's delta
    // reaches the ring as a PointerEvent — contact 9's larger move
    // must not leak into the cursor.
    fn smoke_usb_touchpad_relative_feed_is_first_contact_only() -> TestResult {
        use narf_input::evdev::{DeviceCaps, ROUTER};

        let blob = narf_hid::ptp::__ptp_descriptor_blob();
        let parsed = match descriptor::parse(blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("PTP blob parse"),
        };
        let profile = match ptp::detect(&parsed) {
            Some(p) => p,
            None => return TestResult::Fail("PTP detect rejected the blob"),
        };
        let contacts_max = profile.contacts_max;
        let (evdev_id, evdev_node) = ROUTER.register_device(DeviceCaps::new());
        let pad = Arc::new(PtpTouchpad {
            slot_id: 0,
            interrupt_in_dci: 1,
            interface_num: 0,
            hub_port: None,
            profile,
            mt: None,
            last_xy: IrqSafeSpinLock::new(None),
            last_button: IrqSafeSpinLock::new(0),
            ptp_evdev: IrqSafeSpinLock::new(PtpPumpState::new(
                contacts_max,
                hid_multitouch::lookup_class(MtClass::Win8).quirks,
            )),
            recovery: IrqSafeSpinLock::new(
                narf_input_driver::hid_mt_transport_recovery::TransportRecovery::new(),
            ),
            gate: PumpGate::new(),
            parsed,
            evdev_id,
            evdev_node,
        });

        init_global_ring(64);
        __reset_global_ring_for_test();

        // Anchor frame: no motion yet, no button edge.
        let f1 = hid_multitouch::__build_ptp_decoded_for_test(
            &[(7, true, 100, 200), (9, true, 300, 400)],
            false,
        );
        if emit_events(&pad, f1) != 0 {
            ROUTER.unregister_device(evdev_id);
            return TestResult::Fail("anchor frame must emit no PointerEvent");
        }
        if pop_pointer().is_some() {
            ROUTER.unregister_device(evdev_id);
            return TestResult::Fail("anchor frame leaked a PointerEvent to the ring");
        }

        // Both contacts move; only contact 7's delta (+10, +10)
        // may reach the ring — contact 9 moved (+200, +200).
        let f2 = hid_multitouch::__build_ptp_decoded_for_test(
            &[(7, true, 110, 210), (9, true, 500, 600)],
            false,
        );
        if emit_events(&pad, f2) != 1 {
            ROUTER.unregister_device(evdev_id);
            return TestResult::Fail("move frame must emit exactly one PointerEvent");
        }
        let p = match pop_pointer() {
            Some(p) => p,
            None => {
                ROUTER.unregister_device(evdev_id);
                return TestResult::Fail("expected one PointerEvent on the ring");
            }
        };
        if p.dx != 10 || p.dy != 10 {
            ROUTER.unregister_device(evdev_id);
            return TestResult::Fail("PointerEvent must carry contact 7's delta only");
        }
        if pop_pointer().is_some() {
            ROUTER.unregister_device(evdev_id);
            return TestResult::Fail("move frame emitted a second PointerEvent");
        }

        // Button edge with no motion: one event, LEFT pressed.
        let f3 = hid_multitouch::__build_ptp_decoded_for_test(
            &[(7, true, 110, 210), (9, true, 500, 600)],
            true,
        );
        if emit_events(&pad, f3) != 1 {
            ROUTER.unregister_device(evdev_id);
            return TestResult::Fail("button frame must emit exactly one PointerEvent");
        }
        let p = match pop_pointer() {
            Some(p) => p,
            None => {
                ROUTER.unregister_device(evdev_id);
                return TestResult::Fail("expected button PointerEvent on the ring");
            }
        };
        ROUTER.unregister_device(evdev_id);
        if p.dx != 0 || p.dy != 0 || p.buttons != PointerButtons::LEFT {
            return TestResult::Fail("button event must be dx=0 dy=0 LEFT");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/touchpad",
        smoke_usb_touchpad_relative_feed_is_first_contact_only
    );

    fn smoke_usb_touchpad_transport_error_action() -> TestResult {
        // Issue #2806: re-arm transient errors, give up at cap.
        if transport_error_action(1) != TransportErrorAction::Rearm
            || transport_error_action(TRANSPORT_ERROR_LIMIT - 1) != TransportErrorAction::Rearm
        {
            return TestResult::Fail("transient errors must re-arm");
        }
        if transport_error_action(TRANSPORT_ERROR_LIMIT)
            != TransportErrorAction::ReleaseAndUnregister
            || transport_error_action(TRANSPORT_ERROR_LIMIT + 5)
                != TransportErrorAction::ReleaseAndUnregister
        {
            return TestResult::Fail("errors at/over cap must release+unregister");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/hid/touchpad",
        smoke_usb_touchpad_transport_error_action
    );
}

/// What a USB touchpad resume must do before it writes the modes again
/// (issue #2806). Both Linux callbacks always write them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UsbResumeAction {
    /// `mt_reset_resume`: the pad was reset and forgot its fingers, so lift
    /// them first.
    ReleaseAndReapplyMode,
    /// `mt_resume`: send `SET_IDLE` first, which some pads need.
    IdleAndReapplyMode,
}

/// Decide the resume action from whether this is a reset-resume.
pub fn usb_resume_action(reset_resume: bool) -> UsbResumeAction {
    if reset_resume {
        UsbResumeAction::ReleaseAndReapplyMode
    } else {
        UsbResumeAction::IdleAndReapplyMode
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod flood2_2806_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_usb_touchpad_resume_action() -> TestResult {
        // This used to expect a plain resume with the mode still applied to
        // do nothing. Linux `mt_resume` always sends SET_IDLE and the modes:
        // `mt_suspend` turned the reports off.
        if usb_resume_action(true) != UsbResumeAction::ReleaseAndReapplyMode
            || usb_resume_action(false) != UsbResumeAction::IdleAndReapplyMode
        {
            return TestResult::Fail("a reset-resume releases; a plain resume sends SET_IDLE");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/usb/touchpad", smoke_usb_touchpad_resume_action);

    /// A pad that records what it is sent: `(0, [])` for SET_IDLE, else the
    /// Feature report ID and body.
    struct FakePad {
        sent: IrqSafeSpinLock<Vec<(u8, Vec<u8>)>>,
    }

    #[async_trait]
    impl MtFeatureIo for FakePad {
        async fn get_feature(&self, _id: u8, buf: &mut [u8]) -> Result<usize, MtFeatureError> {
            buf.fill(0);
            Ok(buf.len())
        }

        async fn set_feature(&self, report_id: u8, body: &[u8]) -> Result<(), MtFeatureError> {
            self.sent.lock().push((report_id, body.to_vec()));
            Ok(())
        }
    }

    #[async_trait]
    impl PadPmIo for FakePad {
        async fn set_idle(&self) -> Result<(), MtFeatureError> {
            self.sent.lock().push((0, Vec::new()));
            Ok(())
        }
    }

    fn smoke_usb_touchpad_suspend_resume_reports() -> TestResult {
        // The shared fixture has a Device Mode report only: add one with the
        // latency mode and the two selective-reporting switches.
        let mut blob = narf_hid::ptp::__ptp_descriptor_blob().to_vec();
        blob.extend_from_slice(&[
            0x05, 0x0D, 0x09, 0x0E, 0xA1, 0x01, // Configuration collection
            0x85, 0x07, // Report ID (7)
            0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, // one-bit fields
            0x09, 0x60, 0xB1, 0x02, // Latency Mode, Feature
            0x09, 0x57, 0xB1, 0x02, // Surface Switch, Feature
            0x09, 0x58, 0xB1, 0x02, // Button Switch, Feature
            0x75, 0x05, 0xB1, 0x03, // padding
            0xC0,
        ]);
        let parsed = match descriptor::parse(&blob) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("PTP blob parse"),
        };
        let Some(profile) = ptp::detect(&parsed) else {
            return TestResult::Fail("PTP detect rejected the blob");
        };
        let contacts_max = profile.contacts_max;
        let (evdev_id, evdev_node) = ROUTER.register_device(DeviceCaps::new());
        let pad = PtpTouchpad {
            slot_id: 0,
            interrupt_in_dci: 1,
            interface_num: 0,
            hub_port: None,
            profile,
            mt: None,
            last_xy: IrqSafeSpinLock::new(Some((5, 5))),
            last_button: IrqSafeSpinLock::new(1),
            ptp_evdev: IrqSafeSpinLock::new(PtpPumpState::new(
                contacts_max,
                hid_multitouch::lookup_class(MtClass::Win8).quirks,
            )),
            recovery: IrqSafeSpinLock::new(
                narf_input_driver::hid_mt_transport_recovery::TransportRecovery::new(),
            ),
            gate: PumpGate::new(),
            parsed,
            evdev_id,
            evdev_node,
        };
        let io = FakePad {
            sent: IrqSafeSpinLock::new(Vec::new()),
        };
        // Device Mode stays Touchpad (3); report 7 holds the latency bit, then
        // the surface and button switches.
        let asleep = [(3u8, alloc::vec![3u8]), (7, alloc::vec![0b001])];
        let awake = [(3u8, alloc::vec![3u8]), (7, alloc::vec![0b110])];

        let suspended = narf_scheduler::block_on_spin(suspend_pad(&pad, &io)).is_ok();
        let slept = core::mem::take(&mut *io.sent.lock());
        let lifted = pad.last_xy.lock().is_none() && *pad.last_button.lock() == 0;

        let resumed = narf_scheduler::block_on_spin(resume_pad(&pad, &io, false)).is_ok();
        let mut woke = core::mem::take(&mut *io.sent.lock());

        *pad.last_button.lock() = 1;
        let reset = narf_scheduler::block_on_spin(resume_pad(&pad, &io, true)).is_ok();
        let reset_sent = core::mem::take(&mut *io.sent.lock());
        let reset_lifted = *pad.last_button.lock() == 0;
        ROUTER.unregister_device(evdev_id);

        if !(suspended && resumed && reset) {
            return TestResult::Fail("the mode reports must be accepted");
        }
        if slept != asleep || !lifted {
            return TestResult::Fail("suspend must lift the finger and stop the reports");
        }
        if woke.is_empty() || woke.remove(0) != (0, Vec::new()) || woke != awake {
            return TestResult::Fail("resume must send SET_IDLE, then the modes");
        }
        if reset_sent != awake || !reset_lifted {
            return TestResult::Fail("a reset-resume must lift, then send the modes");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/touchpad",
        smoke_usb_touchpad_suspend_resume_reports
    );
}
