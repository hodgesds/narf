// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/crypto/virtio/virtio_crypto_core.c,
// drivers/crypto/virtio/virtio_crypto_mgr.c,
// drivers/crypto/virtio/virtio_crypto_skcipher_algs.c,
// drivers/crypto/virtio/virtio_crypto_akcipher_algs.c,
// include/uapi/linux/virtio_crypto.h.
// Linux kernel credits: see LICENSES.md.

//! virtio-crypto PCI driver (VirtIO 1.2 §5.9; AKCIPHER from the 1.3
//! draft), registered with the crypto API as an offload engine.
//!
//! Layers, bottom up:
//!
//! - [`proto`]: the wire format, both the legacy (padded) and
//!   `VIRTIO_CRYPTO_F_REVISION_1` encodings, session and stateless
//!   requests;
//! - [`device`]: the PCI function — feature negotiation, configuration,
//!   control and data virtqueues, MSI-X completion, reset and teardown;
//! - [`engine`]: sessions and requests over any [`engine::Transport`];
//! - [`algs`]: the crypto-API implementations. [`algs::register_algs`]
//!   is the one registration entry point and hands the registry trait
//!   objects only, so the driver can move into a loadable module
//!   unchanged;
//! - [`model`]: a software device behind the same transport, for the
//!   kernel tests (`drivers/virtio/crypto`) of what QEMU's backend does
//!   not implement.
//!
//! Probe registers what the device advertises at priority 150 (Linux's
//! virtio priority) with `offload: true`. Bound devices are listed by
//! [`devices`]; [`remove`] tears one down (unregistering its algorithms
//! first) and hands back what a re-probe ([`attach`]) needs.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};
use narf_lib::sync::{shared_arc, SharedRegistryLock};

use crate::pci::VirtioPciError;

pub mod algs;
pub mod der;
pub mod device;
pub mod engine;
pub mod model;
pub mod proto;

mod tests;

pub use algs::{register_algs, unregister_algs, Registration, PRIORITY_VIRTIO};
pub use device::VirtioCryptoPci;
pub use engine::Engine;
pub use proto::VIRTIO_CRYPTO_PCI_DEVICE;

/// PCI vendor id of virtio devices.
pub const VIRTIO_PCI_VENDOR: u16 = 0x1AF4;

/// One bound device.
#[derive(Debug)]
pub struct CryptoDevice {
    /// Instance number (driver-name suffix `virtio`, `virtio1`, …).
    pub index: usize,
    pub pci: Arc<VirtioCryptoPci>,
    pub engine: Arc<Engine>,
    pub reg: Registration,
}

static DEVICES: SharedRegistryLock<Vec<Arc<CryptoDevice>>> = SharedRegistryLock::new(Vec::new());

/// The bound devices.
pub fn devices() -> Vec<Arc<CryptoDevice>> {
    DEVICES.lock().clone()
}

/// Driver-name suffix of instance `index`.
pub fn suffix(index: usize) -> String {
    if index == 0 {
        String::from("virtio")
    } else {
        format!("virtio{index}")
    }
}

fn free_index() -> usize {
    let g = DEVICES.lock();
    (0..g.len() + 1)
        .find(|i| !g.iter().any(|d| d.index == *i))
        .unwrap_or(g.len())
}

/// Bring up `device` and register its algorithms.
pub fn attach(
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
) -> Result<Arc<CryptoDevice>, VirtioPciError> {
    if DEVICES
        .lock()
        .iter()
        .any(|d| d.pci.bus_device().addr == device.addr)
    {
        return Err(VirtioPciError::InvalidArgument);
    }
    narf_bus::pci::set_command(
        &cap,
        &device,
        narf_bus::pci::cmd::MEM_SPACE
            | narf_bus::pci::cmd::BUS_MASTER
            | narf_bus::pci::cmd::INTX_DISABLE,
    )
    .map_err(|_| VirtioPciError::BarMapFailed)?;
    // SAFETY: the bus hands each function to one driver; `remove`
    // resets and gives it back before any re-attach.
    let pci = shared_arc(unsafe { VirtioCryptoPci::bring_up(device, cap) }?);
    let xport: Arc<dyn engine::Transport> = pci.clone();
    let engine = Engine::new(xport, pci.cfg, pci.format());
    let index = free_index();
    let reg = register_algs(&engine, &suffix(index));
    let dev = shared_arc(CryptoDevice {
        index,
        pci,
        engine,
        reg,
    });
    DEVICES.lock().push(Arc::clone(&dev));
    Ok(dev)
}

/// Tear down instance `index`: unregister its algorithms, reset the
/// device, fail what was in flight. Returns the bus device and the
/// authority to attach it again with.
pub fn remove(index: usize) -> Option<(BusDevice, Cap<BusDeviceCap, Write>)> {
    let dev = {
        let mut g = DEVICES.lock();
        let at = g.iter().position(|d| d.index == index)?;
        g.remove(at)
    };
    unregister_algs(&dev.reg);
    dev.pci.shutdown();
    Some((dev.pci.bus_device(), dev.pci.bus_cap()))
}

/// Log a bound device's configuration and what it registered.
pub fn log_device(dev: &CryptoDevice) {
    use core::fmt::Write as _;
    let c = &dev.pci.cfg;
    let mut w = narf_console::Writer;
    let _ = writeln!(
        w,
        "virtio-crypto{}: {:?} rev1={} dataqueues={} irq={} services=[{}] \
         cipher={:#x} hash={:#x} mac={:#x} aead={:#x} akcipher={:#x}",
        dev.index,
        dev.pci.bus_device().addr,
        dev.pci.format().rev1,
        c.max_dataqueues,
        match dev.pci.msix_mode {
            0 => "polled",
            1 => "msix-shared",
            _ => "msix-per-queue",
        },
        device::services_str(c),
        c.cipher_algos,
        c.hash_algos,
        c.mac_algos,
        c.aead_algos,
        c.akcipher_algos,
    );
    let r = &dev.reg;
    let names: Vec<&str> = r.registered.iter().map(|(n, _)| n.as_str()).collect();
    let _ = writeln!(
        w,
        "virtio-crypto{}: registered {:?}; failed {:?}; refused {:?}; unsupported {:?}",
        dev.index, names, r.failed, r.refused, r.unsupported,
    );
}

fn probe(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Result<(), narf_bus::ProbeError> {
    let dev = attach(device, cap).map_err(|_| narf_bus::ProbeError::BadDevice)?;
    log_device(&dev);
    let name = format!("virtio-crypto.{}", dev.index);
    crate::sleep::register(&name, cap, device, dev.pci.clone());
    if dev.index == 0 {
        narf_drivers::record_bound(narf_drivers::BoundDriver {
            name: String::from("vcrypto0"),
            kind: narf_drivers::BoundKind::Other,
            pci_vid: Some(VIRTIO_PCI_VENDOR),
            pci_did: Some(VIRTIO_CRYPTO_PCI_DEVICE),
            domain: narf_drivers::BoundKind::Other.default_domain(),
        });
    }
    Ok(())
}

/// Register the virtio-crypto PCI driver (device id `0x1054`).
pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "virtio-crypto-pci",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: VIRTIO_PCI_VENDOR,
            device: VIRTIO_CRYPTO_PCI_DEVICE,
        },
        probe,
    });
}
