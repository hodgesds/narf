// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for [`super`]: the connector list, the positional firmware-node
//! pairing and the out-of-band event state.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::intel_gpu_gmbus::PinPair;

fn encoder(port: u8) -> VbtEncoder {
    VbtEncoder {
        port,
        child: 0,
        dsi: false,
        dp: false,
        edp: false,
        hdmi_ddc: None,
        tmds: false,
        type_c: false,
        tc_legacy: false,
        aux_ch: None,
        dedicated_external: false,
        lane_reversal: false,
        dp_dual_mode: false,
        hdmi_max_tmds_khz: 0,
        dp_max_link_rate_khz: 0,
        dp_max_lane_count: 0,
        use_vbt_vswing: false,
    }
}

fn node(name: &str) -> Fwnode {
    Fwnode::Acpi(alloc::format!("\\_SB.PCI0.GFX0.{name}"))
}

const fn conn(kind: ConnectorKind, port: u8) -> IntelConnector {
    IntelConnector { kind, port }
}

/// `intel_ddi_init` per encoder in VBT order: DSI alone; DP or eDP, then
/// HDMI for a non-eDP encoder that got a DDC pin.
fn smoke_setup_outputs_follow_intel_ddi_init() -> TestResult {
    let edp = VbtEncoder {
        dp: true,
        edp: true,
        ..encoder(0)
    };
    let dsi = VbtEncoder {
        dsi: true,
        ..encoder(1)
    };
    let dp_hdmi = VbtEncoder {
        dp: true,
        tmds: true,
        hdmi_ddc: Some(PinPair::Pin2Bxt),
        ..encoder(2)
    };
    let tc = VbtEncoder {
        dp: true,
        type_c: true,
        ..encoder(3)
    };
    // TMDS declared but no DDC pin: no HDMI connector.
    let no_ddc = VbtEncoder {
        dp: true,
        tmds: true,
        ..encoder(4)
    };
    let hdmi_only = VbtEncoder {
        tmds: true,
        hdmi_ddc: Some(PinPair::Pin1Bxt),
        ..encoder(5)
    };
    let got = setup_outputs(&[edp, dsi, dp_hdmi, tc, no_ddc, hdmi_only]);
    let want = vec![
        conn(ConnectorKind::Edp, 0),
        conn(ConnectorKind::Dsi, 1),
        conn(ConnectorKind::DisplayPort, 2),
        conn(ConnectorKind::Hdmi, 2),
        conn(ConnectorKind::DisplayPort, 3),
        conn(ConnectorKind::DisplayPort, 4),
        conn(ConnectorKind::Hdmi, 5),
    ];
    if got != want {
        return TestResult::Fail("connector list differs from intel_ddi_init's order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_oob_hotplug",
    smoke_setup_outputs_follow_intel_ddi_init
);

/// `intel_acpi_assign_connector_fwnodes`: the n-th connector takes the
/// n-th child; eDP/DSI take the `_ADR` 0x1f child when there is one (the
/// positional child is still consumed); connectors past the last child
/// get none.
fn smoke_assign_connector_fwnodes_by_position() -> TestResult {
    let connectors = [
        conn(ConnectorKind::Edp, 0),
        conn(ConnectorKind::DisplayPort, 1),
        conn(ConnectorKind::Hdmi, 1),
        conn(ConnectorKind::DisplayPort, 3),
    ];
    let children = [node("DD01"), node("DD02"), node("DD03")];
    let panel = node("DD1F");
    let got = assign_connector_fwnodes(&connectors, &children, Some(&panel));
    let want = vec![
        Some(panel.clone()),
        Some(node("DD02")),
        Some(node("DD03")),
        None,
    ];
    if got != want {
        return TestResult::Fail("pairing with an integrated child is not positional");
    }
    let got = assign_connector_fwnodes(&connectors, &children, None);
    if got.first() != Some(&Some(node("DD01"))) {
        return TestResult::Fail("eDP without an _ADR 0x1f child must take its positional child");
    }
    // A DSI connector is integrated too.
    let dsi = [conn(ConnectorKind::Dsi, 0)];
    if assign_connector_fwnodes(&dsi, &children, Some(&panel)) != vec![Some(panel)] {
        return TestResult::Fail("DSI must take the _ADR 0x1f child");
    }
    if assign_connector_fwnodes(&connectors, &[], None) != vec![None; 4] {
        return TestResult::Fail("a GPU without children assigns nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_oob_hotplug",
    smoke_assign_connector_fwnodes_by_position
);

/// Install a pairing for the event smokes; returns the old state.
fn install(
    connectors: Vec<IntelConnector>,
    fwnodes: Vec<Option<Fwnode>>,
) -> (
    narf_lib::tcb_arena::TcbVec<IntelConnector>,
    Option<narf_lib::tcb_arena::TcbVec<Option<Fwnode>>>,
    u32,
    u32,
) {
    let connectors: narf_lib::tcb_arena::TcbVec<_> = connectors.into_iter().collect();
    let fwnodes: narf_lib::tcb_arena::TcbVec<_> = fwnodes.into_iter().collect();
    let mut s = OOB.lock();
    let old = (
        core::mem::replace(&mut s.connectors, connectors),
        s.fwnodes.replace(fwnodes),
        s.last_state,
        s.event_bits,
    );
    s.last_state = 0;
    s.event_bits = 0;
    old
}

/// `intel_dp_oob_hotplug_event`: an event for a connector's node sets its
/// pin's event bit and schedules detection only when the pin's last
/// out-of-band state changes; a node no connector has is refused.
fn smoke_oob_event_marks_pin_on_change() -> TestResult {
    HOLD_DETECTION.store(true, Ordering::Release);
    DETECTION_QUEUED.store(false, Ordering::Release);
    let old = install(
        vec![
            conn(ConnectorKind::Edp, 0),
            conn(ConnectorKind::DisplayPort, 3),
        ],
        vec![Some(node("DD1F")), Some(node("DD02"))],
    );
    let r = (|| {
        let tc1 = node("DD02");
        if record_event(&tc1, true) != Ok(true) {
            return Err("a rising out-of-band HPD must need detection");
        }
        schedule_detection();
        {
            let s = OOB.lock();
            if s.event_bits != 1 << 3 || s.last_state != 1 << 3 {
                return Err("the event must mark the connector's port");
            }
        }
        if !DETECTION_QUEUED.load(Ordering::Acquire) {
            return Err("detection must be queued");
        }
        if record_event(&tc1, true) != Ok(false) {
            return Err("an unchanged state must not need detection");
        }
        let unknown = Fwnode::Acpi("\\_SB.PCI0.XHCI.RHUB.SS01".to_string());
        if record_event(&unknown, true) != Err(DpBridgeError::NoSuchConnector) {
            return Err("a node no connector has must be refused");
        }
        if record_event(&tc1, false) != Ok(true) {
            return Err("a falling out-of-band HPD must need detection");
        }
        let s = OOB.lock();
        if s.last_state != 0 || s.event_bits != 1 << 3 {
            return Err("the falling edge must clear the last state");
        }
        Ok(())
    })();
    {
        let mut s = OOB.lock();
        s.connectors = old.0;
        s.fwnodes = old.1;
        s.last_state = old.2;
        s.event_bits = old.3;
    }
    DETECTION_QUEUED.store(false, Ordering::Release);
    HOLD_DETECTION.store(false, Ordering::Release);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_oob_hotplug",
    smoke_oob_event_marks_pin_on_change
);
