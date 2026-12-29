// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! READ_EXT_INFO and its event (Linux v7.4 `read_ext_controller_info`,
//! `ext_info_changed`): what an adapter is, with its class, appearance and
//! names as records of extended inquiry data.

use alloc::vec::Vec;

use narf_filesystem::bluetooth::MgmtSocket;

use super::{
    appearance, controller, current_settings, frame, publish_but, supported_settings,
    EV_EXT_INFO_CHANGED, SETTING_BREDR, SETTING_LE,
};
use crate::controller::ControllerInfo;
use crate::gap::{
    append_record, AD_APPEARANCE, AD_CLASS_OF_DEVICE, AD_COMPLETE_LOCAL_NAME,
    AD_SHORTENED_LOCAL_NAME,
};

/// `name` up to its first NUL.
fn significant(name: &[u8]) -> &[u8] {
    let len = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    &name[..len]
}

/// The records, after their length (Linux `append_eir_data_to_buf`). A name
/// that is not there has an empty one.
fn records(index: u16, info: &ControllerInfo) -> Vec<u8> {
    let settings = current_settings(index);
    let mut eir = Vec::with_capacity(272);
    if settings & SETTING_BREDR != 0 {
        append_record(&mut eir, AD_CLASS_OF_DEVICE, &info.dev_class);
    }
    if settings & SETTING_LE != 0 {
        append_record(&mut eir, AD_APPEARANCE, &appearance(index).to_le_bytes());
    }
    let name = significant(&info.local_name);
    append_record(&mut eir, AD_COMPLETE_LOCAL_NAME, name);
    let short = significant(&info.short_name);
    append_record(&mut eir, AD_SHORTENED_LOCAL_NAME, short);
    let mut data = Vec::with_capacity(2 + eir.len());
    data.extend_from_slice(&(eir.len() as u16).to_le_bytes());
    data.extend_from_slice(&eir);
    data
}

/// The answer to READ_EXT_INFO: `bdaddr (6) + version (1) + manufacturer (2) +
/// supported and current settings (4 each) + eir_len (2) + eir`
/// (`mgmt_rp_read_ext_info`). The socket layer sees it go by and gives the
/// socket [`changed`]'s event from then on, in place of CLASS_OF_DEV_CHANGED
/// and LOCAL_NAME_CHANGED.
pub(super) fn answer(index: u16, info: &ControllerInfo) -> Vec<u8> {
    let mut data = Vec::with_capacity(292);
    data.extend_from_slice(&info.bd_addr);
    data.push(info.hci_version);
    data.extend_from_slice(&info.manufacturer.to_le_bytes());
    data.extend_from_slice(&supported_settings(index).to_le_bytes());
    data.extend_from_slice(&current_settings(index).to_le_bytes());
    data.extend_from_slice(&records(index, info));
    data
}

/// The class, the appearance or a name has changed: EXT_INFO_CHANGED for the
/// sockets that have used READ_EXT_INFO, but for `from`.
pub(super) fn changed(index: u16, from: MgmtSocket) {
    if let Some(ctrl) = controller(index) {
        let data = records(index, &ctrl.info());
        publish_but(from, &frame(EV_EXT_INFO_CHANGED, index, &data));
    }
}
