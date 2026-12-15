// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Owner-scoped module HCI callbacks. The Bluetooth host installs the
//! registry services so the module loader need not depend on its stack.
//!
//! A transport registers against the device context its probe received:
//! a PCI function of class 0x0d11 (Bluetooth RF controller, `btintel_pcie`)
//! or a USB device whose probed configuration carries a Bluetooth HCI
//! interface (`btusb`). Liveness is that context's: a PCI context through
//! `module_device_live`, a USB context through `module_usb::context_live`.

use narf_bus::driver_match::{module_device_live, module_pci_device};
use narf_bus::module_usb;
use narf_lib::sync::IrqSafeSpinLock;

type SendPacket = extern "C" fn(u64, u32, *const u8, usize) -> i32;
type ReceivePacket = extern "C" fn(u64, u32, *mut u8, usize) -> i32;

/// The bus the registering module's device context lives on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HciBus {
    /// A PCI function (`narf_register_pci_driver` probe token).
    Pci,
    /// A USB device (`narf_register_usb_driver` probe token).
    Usb,
}

#[derive(Debug)]
pub struct ModuleHciIo {
    owner: u64,
    token: u64,
    bus: HciBus,
    send: SendPacket,
    receive: ReceivePacket,
}

fn context_live(bus: HciBus, owner: u64, token: u64) -> bool {
    match bus {
        HciBus::Pci => module_device_live(owner, token),
        HciBus::Usb => module_usb::context_live(owner, token),
    }
}

/// USB interface triples Linux `btusb` binds as an HCI interface: the
/// USB-IF Wireless Controller / RF / Bluetooth class (`0xe0/0x01/0x01`) and
/// the vendor-specific `0xff/0x01/0x01` form Broadcom and Apple controllers
/// use (`USB_VENDOR_AND_INTERFACE_INFO(.., 0xff, 0x01, 0x01)`).
pub fn is_bluetooth_interface(class: u8, subclass: u8, protocol: u8) -> bool {
    matches!(class, 0xe0 | 0xff) && subclass == 0x01 && protocol == 0x01
}

/// Whether a configuration descriptor holds a Bluetooth HCI interface.
pub fn config_has_bluetooth_interface(config: &[u8]) -> bool {
    let mut rest = config;
    while let [len, ..] = *rest {
        let len = usize::from(len);
        let Some((descriptor, tail)) = rest.split_at_checked(len).filter(|_| len >= 2) else {
            return false;
        };
        if let [_, 0x04, _, _, _, class, subclass, protocol, ..] = *descriptor {
            if is_bluetooth_interface(class, subclass, protocol) {
                return true;
            }
        }
        rest = tail;
    }
    false
}

/// The bus `token` names for `owner`, if it is a device a Bluetooth HCI
/// transport may register on.
fn hci_context(owner: u64, token: u64) -> Option<HciBus> {
    if let Some((device, _)) = module_pci_device(owner, token) {
        return (device.id.class >> 8 == 0x0d11).then_some(HciBus::Pci);
    }
    if !module_usb::context_live(owner, token) {
        return None;
    }
    let mut config = alloc::vec![0u8; module_usb::MAX_CONFIG_DESCRIPTOR];
    let (status, len) = module_usb::config_descriptor(owner, token, &mut config);
    (status == 0 && config_has_bluetooth_interface(&config[..len.min(config.len())]))
        .then_some(HciBus::Usb)
}

impl ModuleHciIo {
    /// Whether this transport still owns the same live device context.
    pub fn is_live(&self) -> bool {
        context_live(self.bus, self.owner, self.token)
    }

    /// The bus the transport's device is on.
    pub fn bus(&self) -> HciBus {
        self.bus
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
    let Some(bus) = hci_context(owner, token) else {
        return -19;
    };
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
            bus,
            send,
            receive,
        },
    );
    if result == 0 && !context_live(bus, owner, token) {
        (host.retire_token)(owner, token);
        return -19;
    }
    result
}

pub(crate) fn control(owner: u64, token: u64, operation: u32) -> i32 {
    if operation < 3 && !module_device_live(owner, token) && !module_usb::context_live(owner, token)
    {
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
