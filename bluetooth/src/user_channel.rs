// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `HCI_CHANNEL_USER` (Linux v7.4 `hci_sock_bind`, `hci_sock_release`): one
//! socket takes a controller that is off for itself. The controller is on for
//! that socket alone, which sends and gets every packet, and this side's own
//! stack does nothing with it. For mgmt it is not there until the socket is
//! closed.

use alloc::vec::Vec;

use narf_filesystem::bluetooth::{publish_mgmt_event, MgmtSocket};
use narf_lib::errno::{EBUSY, ENODEV, ERFKILL, EUSERS};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::SharedAlloc;

use crate::{controller, mgmt, pm, pump, rfkill};

/// A controller that a socket has for itself (Linux `HCI_USER_CHANNEL`).
#[derive(Debug)]
struct Holder {
    dev: u16,
    socket: MgmtSocket,
    /// The controller is on for it (Linux `HCI_UP`).
    open: bool,
}

/// At most one for each controller. The pump looks at them in its own domain.
static HOLDERS: IrqSafeSpinLock<Vec<Holder, SharedAlloc>> =
    IrqSafeSpinLock::new(Vec::new_in(SharedAlloc));

/// Whether a socket has controller `dev` for itself.
pub(crate) fn holds(dev: u16) -> bool {
    HOLDERS.lock().iter().any(|h| h.dev == dev)
}

/// Whether controller `dev` is on for such a socket.
pub(crate) fn is_open(dev: u16) -> bool {
    HOLDERS.lock().iter().any(|h| h.dev == dev && h.open)
}

/// `socket` takes controller `dev` for itself with `take`, and gives it back
/// without. An error is what its bind() fails with, as a positive errno.
pub fn switch(dev: u16, socket: MgmtSocket, take: bool) -> Result<(), i64> {
    if take {
        return self::take(dev, socket);
    }
    release(dev, socket);
    Ok(())
}

fn take(dev: u16, socket: MgmtSocket) -> Result<(), i64> {
    if !controller::is_live(usize::from(dev)) {
        return Err(ENODEV);
    }
    let powered = mgmt::is_powered(dev);
    {
        let mut holders = HOLDERS.lock();
        let held = holders.iter().find(|h| h.dev == dev).map(|h| h.open);
        if powered || held == Some(true) {
            return Err(EBUSY);
        }
        // Another one is just taking it.
        if held.is_some() {
            return Err(EUSERS);
        }
        holders.push(Holder {
            dev,
            socket,
            open: false,
        });
    }
    mgmt::taken_over(dev);
    if rfkill::is_blocked(usize::from(dev)) {
        forget(dev);
        publish_mgmt_event(&mgmt::index_added(dev));
        return Err(ERFKILL);
    }
    drop_packets(dev);
    if let Some(held) = HOLDERS.lock().iter_mut().find(|h| h.dev == dev) {
        held.open = true;
    }
    pm::unpark_mgmt(usize::from(dev));
    Ok(())
}

/// `socket` is closed: the controller is off, and there for mgmt again. One
/// that has gone meanwhile, or belongs to another socket, stays as it is.
fn release(dev: u16, socket: MgmtSocket) {
    let holds = |h: &Holder| h.dev == dev && h.socket == socket;
    if !HOLDERS.lock().iter().any(holds) {
        return;
    }
    pm::park_mgmt(usize::from(dev));
    drop_packets(dev);
    forget(dev);
    publish_mgmt_event(&mgmt::index_added(dev));
}

/// What the controller has sent before is for nobody.
fn drop_packets(dev: u16) {
    while pump::take_socket_event(usize::from(dev)).is_some() {}
}

/// Controller `dev` has gone, or nobody has it for itself any more.
pub(crate) fn forget(dev: u16) {
    HOLDERS.lock().retain(|h| h.dev != dev);
}

/// Test-only: forget all controllers.
#[doc(hidden)]
pub(crate) fn __test_reset() {
    HOLDERS.lock().clear();
}
