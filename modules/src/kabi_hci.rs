// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Owner-scoped module HCI callbacks. The Bluetooth host installs the
//! registry services so the module loader need not depend on its stack.

use narf_bus::driver_match::{module_device_live, module_pci_device};
use narf_lib::sync::IrqSafeSpinLock;

type SendPacket = extern "C" fn(u64, u32, *const u8, usize) -> i32;
type ReceivePacket = extern "C" fn(u64, u32, *mut u8, usize) -> i32;

#[derive(Debug)]
pub struct ModuleHciIo {
    owner: u64,
    token: u64,
    send: SendPacket,
    receive: ReceivePacket,
}

impl ModuleHciIo {
    /// Whether this transport still owns the same live PCI context.
    pub fn is_live(&self) -> bool {
        module_device_live(self.owner, self.token)
    }

    /// Lend a single packet body to this device's transmit callback.
    pub fn send(&self, packet: u32, bytes: &[u8]) -> i32 {
        if !self.is_live() {
            return -19;
        }
        crate::call_in_module_context(self.owner, || {
            (self.send)(self.token, packet, bytes.as_ptr(), bytes.len())
        })
    }

    /// Lend space for one packet body to this device's receive callback.
    pub fn receive(&self, packet: u32, out: &mut [u8]) -> i32 {
        if !self.is_live() {
            return -19;
        }
        crate::call_in_module_context(self.owner, || {
            (self.receive)(self.token, packet, out.as_mut_ptr(), out.len())
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HostServices {
    pub register: fn(u64, u64, ModuleHciIo) -> i32,
    pub control: fn(u64, u64, u32) -> i32,
    pub retire_token: fn(u64, u64),
    pub retire_owner: fn(u64),
}

static HOST: IrqSafeSpinLock<Option<HostServices>> = IrqSafeSpinLock::new(None);

/// Install the in-tree Bluetooth stack's control hooks.
pub fn install_host(services: HostServices) {
    *HOST.lock() = Some(services);
}

pub(crate) fn register(owner: u64, token: u64, send: usize, receive: usize) -> i32 {
    let Some((device, _)) = module_pci_device(owner, token) else {
        return -19;
    };
    if device.id.class >> 8 != 0x0d11 {
        return -19;
    }
    let Some(module) = crate::registry::lookup_by_id(crate::symbols::ModuleId(owner)) else {
        return -19;
    };
    if !module.image.lock().as_ref().is_some_and(|image| {
        [send, receive].into_iter().all(|address| {
            (address as u64)
                .checked_sub(image.base)
                .is_some_and(|offset| offset < image.len() as u64)
        })
    }) {
        return -22;
    }
    let Some(host) = *HOST.lock() else {
        return -19;
    };
    // SAFETY: the loaded module supplies executable addresses within its own
    // image and promises the C signatures. The call gate pins the owner.
    let (send, receive) = unsafe {
        (
            core::mem::transmute::<usize, SendPacket>(send),
            core::mem::transmute::<usize, ReceivePacket>(receive),
        )
    };
    let result = (host.register)(
        owner,
        token,
        ModuleHciIo {
            owner,
            token,
            send,
            receive,
        },
    );
    if result == 0 && !module_device_live(owner, token) {
        (host.retire_token)(owner, token);
        return -19;
    }
    result
}

pub(crate) fn control(owner: u64, token: u64, operation: u32) -> i32 {
    if operation < 3 && !module_device_live(owner, token) {
        return -19;
    }
    let host = *HOST.lock();
    host.map_or(-19, |host| (host.control)(owner, token, operation))
}

pub(crate) fn retire_token(owner: u64, token: u64) {
    let host = *HOST.lock();
    if let Some(host) = host {
        (host.retire_token)(owner, token);
    }
}

pub(crate) fn retire_owner(owner: u64) {
    let host = *HOST.lock();
    if let Some(host) = host {
        (host.retire_owner)(owner);
    }
}
