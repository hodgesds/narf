// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which side of a BR/EDR link this one asks to be (Linux v7.4
//! `hci_conn_request_evt`, `l2cap_connect_ind`, `hci_conn_switch_role`). It
//! stays the peripheral of a link that comes in unless a listening socket or
//! HCISETLINKMODE has it be the central.

use alloc::collections::BTreeMap;

use narf_lib::sync::SharedRegistryLock;

use super::PumpCore;
use crate::l2cap_server::ServiceSpace;
use crate::mgmt::facts;
use crate::opcode as op;

/// `HCI_LM_MASTER` and `HCI_LM_ACCEPT` (hci.h).
const LINK_MODE_CENTRAL: u32 = 0x0001;
const LINK_MODE_ACCEPT: u32 = 0x8000;

/// What HCISETLINKMODE has set, by controller.
static LINK_MODES: SharedRegistryLock<BTreeMap<usize, u32>> =
    SharedRegistryLock::new(BTreeMap::new());

/// The link mode of controller `index` (Linux `hdev->link_mode`).
pub(crate) fn link_mode(index: usize) -> u32 {
    let modes = LINK_MODES.lock();
    modes.get(&index).copied().unwrap_or(LINK_MODE_ACCEPT)
}

/// Set [`link_mode`], as far as Linux's `hci_dev_cmd` takes it.
pub(crate) fn set_link_mode(index: usize, mode: u32) {
    let mode = mode & (LINK_MODE_CENTRAL | LINK_MODE_ACCEPT);
    LINK_MODES.lock().insert(index, mode);
}

/// Forget the link mode of controller `index`, or of all.
pub(crate) fn forget_link_mode(index: Option<usize>) {
    LINK_MODES
        .lock()
        .retain(|held, _| index.is_some_and(|gone| gone != *held));
}

impl PumpCore {
    /// How a BR/EDR link that comes in is to be accepted: `None` for not at
    /// all, else whether this side asks to be its central. Of the listening
    /// sockets those count that are bound to the address of the controller,
    /// if there are any, and the Security Manager of an LE controller is one
    /// (Linux `l2cap_connect_ind`, `smp_add_cid`).
    pub(super) fn role_for_incoming(&self) -> Option<bool> {
        let known = facts::known(self.index as u16);
        let le = known.is_none_or(|f| f.does_le());
        let mode = link_mode(self.index);
        let (listens, asks) = self.servers.lock().asks_to_be_central(le);
        if !listens && mode & LINK_MODE_ACCEPT == 0 {
            return None;
        }
        let can = known.is_some_and(|f| f.switches_roles());
        Some(can && (asks || mode & LINK_MODE_CENTRAL != 0))
    }

    /// Whether the peer of a link that this side makes may switch roles while
    /// it is made (Linux `hci_acl_create_conn_sync`).
    pub(super) fn lets_peer_switch(&self) -> bool {
        let known = facts::known(self.index as u16);
        known.is_none_or(|f| f.switches_roles()) && link_mode(self.index) & LINK_MODE_CENTRAL == 0
    }

    /// An RFCOMM channel that the peer has opened on `dlci` is accepted. Its
    /// socket may want this side to be the central (Linux
    /// `rfcomm_dlc_accept`).
    pub(super) fn role_for_dlc(&mut self, conn_idx: usize, dlci: u8) {
        let channel = u16::from(dlci >> 1);
        let listener = self.servers.lock().lookup(ServiceSpace::Rfcomm, channel);
        if listener.is_some_and(|l| l.central) {
            self.switch_to_central(conn_idx);
        }
    }

    /// Ask for the central's role on a BR/EDR link, once at a time (Linux
    /// `hci_conn_switch_role`). The Role Change event tells how it went.
    fn switch_to_central(&mut self, conn_idx: usize) {
        let conn = &mut self.connections[conn_idx];
        if conn.le || conn.cross.central || conn.cross.switching {
            return;
        }
        conn.cross.switching = true;
        // BD_ADDR, role: central (§7.2.8).
        let mut params = [0u8; 7];
        params[..6].copy_from_slice(&conn.peer_addr[1..]);
        let _ = self.send_command(op::HCI_SWITCH_ROLE, &params);
    }

    /// The controller has not taken Switch Role (Linux `hci_cs_switch_role`).
    pub(super) fn on_role_switch_refused(&mut self) {
        for conn in &mut self.connections {
            conn.cross.switching = false;
        }
    }

    /// Role Change (§7.7.18, Linux `hci_role_change_evt`).
    pub(super) fn on_role_change(&mut self, status: u8, bd_addr: &[u8], role: u8) {
        let is_it = |c: &super::Connection| !c.le && c.peer_addr[1..] == *bd_addr;
        if let Some(conn) = self.connections.iter_mut().find(|c| is_it(c)) {
            conn.cross.switching = false;
        }
        if status == 0 {
            self.on_role(is_it, role);
        }
    }
}
