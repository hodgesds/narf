// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The API77 RSNA owner in external-supplicant mode: readiness is the
//! controlled port (`WLAN_STA_AUTHORIZED`), not an in-driver handshake, and
//! received EAPOL is retained for the control port with its protection
//! state instead of an in-driver supplicant queue.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const STA: [u8; 6] = [2, 9, 9, 9, 9, 9];
const AP: [u8; 6] = [2, 1, 2, 3, 4, 5];

fn external_context(enabled: bool) -> Context {
    let security = ExternalSecurity {
        use_mfp: false,
        privacy: true,
        control_port: narf_wireless::ControlPort {
            enabled,
            over_nl80211: true,
            ..narf_wireless::ControlPort::default()
        },
    };
    // Context owns a radio ledger on drop: fill a default one in place.
    let mut context = Context::default();
    context.active = Some(Exchange {
        session: None,
        port: Some(alloc::boxed::Box::new(external_sme::Port::new(&security))),
        pmf: false,
        igtks: [None, None],
        keys: core::array::from_fn(|_| None),
        incoming: VecDeque::new(),
        pending: None,
        waiting: false,
        complete: true,
        key_api: 2,
        first_keys: true,
    });
    context
}

fn check_ready_follows_port() -> Result<(), &'static str> {
    let mut context = external_context(true);
    if !context.started() || !context.external() || context.ready() || context.needs_service() {
        return Err("external RSNA not started/closed");
    }
    let mut eapol = Vec::new();
    eapol.extend_from_slice(&STA);
    eapol.extend_from_slice(&AP);
    eapol.extend_from_slice(&[0x88, 0x8e, 2, 3, 0, 0]);
    context.receive(eapol.clone(), false)?;
    let active = context.active.as_mut().unwrap();
    if !active.incoming.is_empty() {
        return Err("external EAPOL entered the in-driver supplicant queue");
    }
    let rx = active.port.as_mut().unwrap().take_rx();
    if rx.len() != 1 || rx[0].ethernet != eapol || !rx[0].unencrypted || !rx[0].to_owner {
        return Err("external EAPOL not retained for the control port");
    }
    active.port.as_mut().unwrap().open = true;
    if !context.ready() {
        return Err("authorized external port not ready");
    }
    if !external_context(false).ready() {
        return Err("association without CONTROL_PORT not authorized");
    }
    Ok(())
}
fn smoke_iwl_ext_gen2_ready_follows_port() -> TestResult {
    match check_ready_follows_port() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_gen2_ready_follows_port
);
