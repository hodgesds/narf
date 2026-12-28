// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Out-of-band hotplug for Intel display connectors: firmware nodes for
//! the connectors, and the HPD the Type-C DisplayPort Alt Mode driver
//! reports for one of them.
//!
//! Linux ref: `drivers/gpu/drm/i915/display/intel_acpi.c`
//! (`intel_acpi_assign_connector_fwnodes`), `intel_dp.c`
//! (`intel_dp_oob_hotplug_event`), `intel_hotplug.c`
//! (`intel_hpd_schedule_detection`, `i915_hotplug_work_func`) and the
//! connector order `intel_display.c::intel_setup_outputs` /
//! `intel_ddi.c::intel_ddi_init` create.
//!
//! **Firmware nodes.** The connectors are paired, in DRM list order, with
//! the GPU's ACPI child nodes in namespace order. Each connector takes
//! the next child, used or not. An eDP, LVDS or DSI connector takes the
//! child at `_ADR` 0x1f instead when the GPU has one. The pairing is by
//! position, not by matching `_ADR` to a connector's ACPI id. The list is
//! the one `intel_setup_outputs` builds from the VBT
//! ([`crate::intel_gpu_vbt::Vbt::encoders`]): per encoder in VBT order, a
//! DSI connector, or a DP/eDP connector and then, for non-eDP, an HDMI
//! connector when one is created.
//!
//! **Events.** An event for a connector with that node is compared with
//! the last out-of-band state of its HPD pin. When it differs, the pin's
//! event bit is set and detection is scheduled. Detection runs as a task
//! with no lock held. For a Type-C DDI the Alt Mode bridge drives
//! ([`crate::intel_gpu_dp_bridge`]), it starts or stops that DDI's
//! session. Every other pin gets the external-output hotplug pass
//! ([`crate::intel_gpu::poll_dp_hpd_events`]), which drains the Display
//! 14+ Type-C (PICA) hotplug and the combo ports.
//!
//! LINUX-GAP:
//! - The nodes are assigned at the first event once the GPU's ACPI
//!   companion resolves (Linux assigns them at display probe). NARF's
//!   companion lookup waits for the platform's power authority.
//! - The list needs a parsed VBT on a platform `Vbt::encoders` models:
//!   Tiger, Rocket, Alder Lake (S and P/N), DG1 and Meteor Lake. Without
//!   one (no VBT, Ice Lake, Lunar or Panther Lake) no connector has a node
//!   and every event finds no connector. Linux's no-VBT defaults are not
//!   built.
//! - A declared eDP connector is listed even when its panel later fails
//!   `intel_edp_init_connector`, which removes it in Linux.
//! - Pins are keyed by port (Linux `hpd_pin`), one to one on these
//!   platforms.
//! - A Type-C session's detection uses the out-of-band state, and its
//!   lane count comes from the FIA.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_drivers_usbpd::acpi_glue::{acpi_child_nodes, acpi_find_child_device};
use narf_drivers_usbpd::dp_gpu_bridge::{DpBridgeError, Fwnode};
use narf_lib::sync::IrqSafeSpinLock;

use crate::intel_gpu_ddi::Ddi;
use crate::intel_gpu_vbt::{Vbt, VbtEncoder, VbtPlatform};

/// `_ADR` of the integrated panel's child on most Intel platforms.
const INTEGRATED_PANEL_ADR: u64 = 0x1f;

/// A connector's DRM type, as far as the pairing tells them apart.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConnectorKind {
    /// `DRM_MODE_CONNECTOR_DSI`.
    Dsi,
    /// `DRM_MODE_CONNECTOR_eDP`.
    Edp,
    /// `DRM_MODE_CONNECTOR_DisplayPort`.
    DisplayPort,
    /// `DRM_MODE_CONNECTOR_HDMIA`.
    Hdmi,
}

impl ConnectorKind {
    /// The integrated-display types that prefer the `_ADR` 0x1f child.
    fn integrated(self) -> bool {
        matches!(self, ConnectorKind::Dsi | ConnectorKind::Edp)
    }
}

/// One connector `intel_setup_outputs` creates.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IntelConnector {
    pub kind: ConnectorKind,
    /// Linux `enum port` of its encoder.
    pub port: u8,
}

/// The connectors `intel_ddi_init` creates for `encoders`, in DRM list
/// order.
pub fn setup_outputs(encoders: &[VbtEncoder]) -> Vec<IntelConnector> {
    let mut out = Vec::new();
    for e in encoders {
        if e.dsi {
            out.push(IntelConnector {
                kind: ConnectorKind::Dsi,
                port: e.port,
            });
            continue;
        }
        if e.dp {
            out.push(IntelConnector {
                kind: if e.edp {
                    ConnectorKind::Edp
                } else {
                    ConnectorKind::DisplayPort
                },
                port: e.port,
            });
        }
        if !e.edp && e.hdmi_ddc.is_some() {
            out.push(IntelConnector {
                kind: ConnectorKind::Hdmi,
                port: e.port,
            });
        }
    }
    out
}

/// `intel_acpi_assign_connector_fwnodes`: each connector's node, by
/// position. `children` are the GPU's child nodes in order; `integrated`
/// is its `_ADR` 0x1f child. A connector past the last child gets none.
pub fn assign_connector_fwnodes(
    connectors: &[IntelConnector],
    children: &[Fwnode],
    integrated: Option<&Fwnode>,
) -> Vec<Option<Fwnode>> {
    let mut out = alloc::vec![None; connectors.len()];
    for (i, c) in connectors.iter().enumerate() {
        // Always the next child, even when the last was not used.
        let Some(child) = children.get(i) else {
            break;
        };
        out[i] = Some(match integrated {
            Some(node) if c.kind.integrated() => node.clone(),
            _ => child.clone(),
        });
    }
    out
}

#[derive(Debug)]
struct OobState {
    /// The connector list, from the VBT.
    connectors: narf_lib::tcb_arena::TcbVec<IntelConnector>,
    /// `connector->fwnode` per connector, once assigned.
    fwnodes: Option<narf_lib::tcb_arena::TcbVec<Option<Fwnode>>>,
    /// `hotplug.oob_hotplug_last_state`, by port.
    last_state: u32,
    /// `hotplug.event_bits`, by port.
    event_bits: u32,
}

static OOB: IrqSafeSpinLock<OobState> = IrqSafeSpinLock::new(OobState {
    connectors: narf_lib::tcb_arena::TcbVec::new(),
    fwnodes: None,
    last_state: 0,
    event_bits: 0,
});

/// `hotplug_work` queued and not yet started.
static DETECTION_QUEUED: AtomicBool = AtomicBool::new(false);

/// Test hold: detection is queued but never spawned.
#[cfg(any(test, feature = "kernel-test"))]
static HOLD_DETECTION: AtomicBool = AtomicBool::new(false);

/// Record the connector list the VBT declares (`intel_bios_init` then
/// `intel_setup_outputs`), dropping any earlier pairing. `None`: no VBT,
/// or a platform `Vbt::encoders` does not model.
pub(crate) fn install_vbt(vbt: Option<(&Vbt, VbtPlatform)>) {
    let connectors = vbt.map_or(Vec::new(), |(vbt, platform)| {
        setup_outputs(&vbt.encoders(platform))
    });
    let mut s = OOB.lock();
    s.connectors = connectors.into_iter().collect();
    s.fwnodes = None;
}

/// The GPU's ACPI companion, its children and its `_ADR` 0x1f child.
fn firmware_children() -> Option<(Vec<Fwnode>, Option<Fwnode>)> {
    let device = crate::intel_gpu::with_display_info(|gpu| gpu.device)?;
    let companion = narf_power::pci_sysfs_acpi::companion(&device)?;
    let integrated =
        acpi_find_child_device(&companion, INTEGRATED_PANEL_ADR, false).map(Fwnode::Acpi);
    Some((acpi_child_nodes(&companion), integrated))
}

/// Assign the connectors' nodes if that has not been done yet. The
/// firmware is read with no lock held.
fn ensure_assigned() {
    let connectors = {
        let s = OOB.lock();
        if s.fwnodes.is_some() || s.connectors.is_empty() {
            return;
        }
        s.connectors.clone()
    };
    let Some((children, integrated)) = firmware_children() else {
        return;
    };
    let fwnodes = assign_connector_fwnodes(&connectors, &children, integrated.as_ref());
    let mut s = OOB.lock();
    if s.fwnodes.is_none() && s.connectors.as_slice() == connectors.as_slice() {
        s.fwnodes = Some(fwnodes.into_iter().collect());
    }
}

/// The port of the connector whose node is `fwnode`
/// (`drm_connector_find_by_fwnode`, then `encoder->hpd_pin`).
fn port_for(s: &OobState, fwnode: &Fwnode) -> Option<u8> {
    let fwnodes = s.fwnodes.as_ref()?;
    s.connectors
        .iter()
        .zip(fwnodes)
        .find(|(_, f)| f.as_ref() == Some(fwnode))
        .map(|(c, _)| c.port)
}

/// `intel_dp_oob_hotplug_event`: a connector with `fwnode` takes the
/// event; a change of its pin's out-of-band state schedules detection.
pub fn oob_hotplug_event(fwnode: &Fwnode, connected: bool) -> Result<(), DpBridgeError> {
    if !crate::intel_gpu::is_probed() {
        return Err(DpBridgeError::NoSuchConnector);
    }
    ensure_assigned();
    if record_event(fwnode, connected)? {
        schedule_detection();
    }
    Ok(())
}

/// The state half of [`oob_hotplug_event`]: whether detection is needed.
fn record_event(fwnode: &Fwnode, connected: bool) -> Result<bool, DpBridgeError> {
    let mut s = OOB.lock();
    let port = port_for(&s, fwnode).ok_or(DpBridgeError::NoSuchConnector)?;
    let bit = 1u32 << u32::from(port);
    if connected == (s.last_state & bit != 0) {
        return Ok(false);
    }
    s.event_bits |= bit;
    if connected {
        s.last_state |= bit;
    } else {
        s.last_state &= !bit;
    }
    Ok(true)
}

/// `intel_hpd_schedule_detection`: queue the detection task once.
fn schedule_detection() {
    if DETECTION_QUEUED.swap(true, Ordering::AcqRel) {
        return;
    }
    #[cfg(any(test, feature = "kernel-test"))]
    if HOLD_DETECTION.load(Ordering::Acquire) {
        return;
    }
    // DRIVER_2: out-of-band hotplug detection reads this GPU's
    // pins/registers under the external pass; scalar event bits.
    let _ = narf_scheduler::spawn_in_domain(detect(), narf_lib::id::DomainId::DRIVER_2);
}

/// `i915_hotplug_work_func` for the out-of-band pins: take the event
/// bits, then detect each pin with no spinlock held. The external-output pass
/// comes first: a second detection on another CPU waits for this one and
/// then acts on the newest state, as one work item never runs beside itself.
async fn detect() {
    let pass = crate::intel_gpu::external_pass().await;
    DETECTION_QUEUED.store(false, Ordering::Release);
    let (bits, state) = {
        let mut s = OOB.lock();
        (core::mem::take(&mut s.event_bits), s.last_state)
    };
    let mut poll = false;
    for port in 0..32u8 {
        let bit = 1u32 << port;
        if bits & bit == 0 {
            continue;
        }
        let tc = Ddi::try_from(port)
            .ok()
            .and_then(|ddi| crate::intel_gpu_dp_bridge::oob_detect(ddi, state & bit != 0, &pass));
        if tc.is_none() {
            poll = true;
        }
    }
    if poll {
        crate::intel_gpu::poll_dp_hpd_events_locked(&pass);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "intel_gpu_oob_hotplug_tests.rs"]
mod tests;
