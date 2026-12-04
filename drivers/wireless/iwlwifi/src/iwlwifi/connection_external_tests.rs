// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The Gen3 station owner's external-supplicant port: received EAPOL is
//! retained for the control port with its real protection state
//! (`RX_FLAG_DECRYPTED`), closed-port data never reaches the stack, and TX
//! protection follows the installed PTK (rx.c / tx.c, as external_sme.rs).
use super::super::super::{boot_context::put16, boot_context::put32, scan_api};
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const AP: [u8; 6] = [4; 6];
const STA: [u8; 6] = [2; 6];

fn external_model(enabled: bool) -> Connection {
    let mut connection = Connection::open_model();
    connection.beacon.privacy = true;
    connection.external = Some(Box::new(external_sme::Port::new(
        &narf_wireless::ExternalSecurity {
            use_mfp: false,
            privacy: true,
            control_port: narf_wireless::ControlPort {
                enabled,
                over_nl80211: true,
                ..narf_wireless::ControlPort::default()
            },
        },
    )));
    connection
}

/// A plaintext non-QoS FromDS data MPDU in the v3 RX envelope.
fn plaintext(sn: u16, ethertype: [u8; 2], body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x08, 0x02, 0, 0]);
    frame.extend_from_slice(&STA);
    frame.extend_from_slice(&AP);
    frame.extend_from_slice(&AP);
    frame.extend_from_slice(&(sn << 4).to_le_bytes());
    frame.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0]);
    frame.extend_from_slice(&ethertype);
    frame.extend_from_slice(body);
    let mut payload = alloc::vec![0; 64 + frame.len()];
    put16(&mut payload, 0, frame.len() as u16);
    put32(&mut payload, 12, 3);
    payload[42] = 1;
    payload[64..].copy_from_slice(&frame);
    payload
}

fn check_rx_retains_eapol() -> Result<(), &'static str> {
    let mut c = external_model(true);
    if !c.rx_secure() || c.port_authorized() {
        return Err("external association not protected/closed");
    }
    let eapol = plaintext(1, [0x88, 0x8e], &[2, 3, 0, 0]);
    let mpdu = scan_api::mpdu(&eapol).ok_or("mpdu")?;
    if c.receive_frame(&mpdu).map_err(|_| "rx")?.is_some() {
        return Err("EAPOL delivered on the ordinary data path");
    }
    let rx = c.take_control_port_rx();
    if rx.len() != 1
        || !rx[0].unencrypted
        || !rx[0].to_owner
        || rx[0].ethernet[..6] != STA
        || rx[0].ethernet[6..12] != AP
        || rx[0].ethernet[12..] != [0x88, 0x8e, 2, 3, 0, 0]
    {
        return Err("EAPOL not retained for the control port");
    }
    // A protected BSS never forwards plaintext IP, authorized or not.
    let ip = plaintext(2, [0x08, 0x00], &[0x45, 0]);
    let mpdu = scan_api::mpdu(&ip).ok_or("mpdu")?;
    if c.receive_frame(&mpdu).map_err(|_| "rx")?.is_some() || !c.take_control_port_rx().is_empty() {
        return Err("plaintext data passed the controlled port");
    }
    Ok(())
}
fn smoke_iwl_ext_connection_rx_retains_eapol() -> TestResult {
    match check_rx_retains_eapol() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_connection_rx_retains_eapol
);

fn check_tx_follows_port() -> Result<(), &'static str> {
    let mut c = external_model(true);
    let mut eapol = Vec::new();
    eapol.extend_from_slice(&AP);
    eapol.extend_from_slice(&STA);
    eapol.extend_from_slice(&[0x88, 0x8e, 1, 3, 0, 0]);
    let mut ip = eapol.clone();
    ip[12..14].copy_from_slice(&[0x08, 0x00]);
    if c.tx_protection(&ip, false).is_some() || c.tx_protection(&eapol, false) != Some(false) {
        return Err("closed port admitted data or protected EAPOL without a PTK");
    }
    c.pairwise_key = Some(security::Key::ccmp([7; 16]));
    if c.tx_protection(&eapol, false) != Some(true) || c.tx_protection(&eapol, true) != Some(false)
    {
        return Err("EAPOL protection ignores the PTK or no_encrypt");
    }
    c.external.as_mut().unwrap().open = true;
    if !c.port_authorized() || c.tx_protection(&ip, false) != Some(true) {
        return Err("authorized port did not protect data");
    }
    // Without NL80211_ATTR_CONTROL_PORT the AP is authorized at association.
    if !external_model(false).port_authorized() {
        return Err("association without CONTROL_PORT left the port closed");
    }
    Ok(())
}
fn smoke_iwl_ext_connection_tx_follows_port() -> TestResult {
    match check_tx_follows_port() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/external",
    smoke_iwl_ext_connection_tx_follows_port
);
