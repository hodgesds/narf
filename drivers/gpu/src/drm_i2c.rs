// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Display DDC buses as I2C adapters: the shared half of what Linux's DRM
//! drivers do when they `i2c_add_adapter` their DDC engines, so the I2C
//! core publishes `/dev/i2c-<N>` and `/sys/bus/i2c/devices/i2c-<N>` for
//! them and ddcutil / i2c-tools can reach a monitor's DDC/CI (0x37) and
//! EDID (0x50) targets.
//!
//! - Names follow the Linux drivers byte for byte: [`amdgpu_dm_i2c_name`]
//!   (`amdgpu_dm_create_i2c`), [`amdgpu_dm_aux_name`]
//!   (`amdgpu_dm_initialize_dp_connector`) and [`i915_gmbus_name`]
//!   (`intel_gmbus_setup`). ddcutil keys on them.
//! - Every adapter's `dev.parent` is the GPU's PCI function
//!   ([`pci_parent`]), as `adapter.dev.parent = &pdev->dev`.
//! - [`register`] / [`unregister_card`] keep the per-card list so a GPU's
//!   adapters go away with it (`i2c_del_adapter` in the driver's remove).
//! - [`set_connector_ddc`] records a connector's DDC adapter
//!   (`drm_connector_init_with_ddc`), which the connector's sysfs device
//!   links as `ddc` (`drm_sysfs_connector_add`).
//!
//! A driver contributes the transfer itself as an
//! [`narf_drivers_i2c::I2cBus`] implementation (its `master_xfer`), holding
//! whatever power reference and bus lock its own DDC users take.
//!
//! Ref: drivers/gpu/drm/amd/display/amdgpu_dm/amdgpu_dm_connector.c
//! (`amdgpu_dm_create_i2c`), amdgpu_dm_mst_types.c
//! (`amdgpu_dm_initialize_dp_connector`),
//! drivers/gpu/drm/i915/display/intel_gmbus.c (`intel_gmbus_setup`,
//! `intel_gmbus_teardown`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_drivers_i2c::registry::{self, I2cAdapter};
use narf_drivers_i2c::smbus::{self, I2cFunc, SmbusOp};
use narf_drivers_i2c::{I2cBus, I2cError, I2cMsg, I2cOp};
use narf_lib::sync::{shared_arc, with_shared_alloc, IrqSafeSpinLock};
use narf_scheduler::domain_scope::DomainTask;

/// `"AMDGPU DM i2c hw bus %d"` for DC link `link_index`.
pub fn amdgpu_dm_i2c_name(link_index: u32) -> String {
    format!("AMDGPU DM i2c hw bus {link_index}")
}

/// `"AMDGPU DM aux hw bus %d"`: the I2C-over-AUX adapter of a DP link.
pub fn amdgpu_dm_aux_name(link_index: u32) -> String {
    format!("AMDGPU DM aux hw bus {link_index}")
}

/// `"i915 gmbus %s"` for a `gmbus_pins_*` entry's name ("dpb", "tc1"…).
pub fn i915_gmbus_name(pin: &str) -> String {
    format!("i915 gmbus {pin}")
}

/// The `/sys/devices/` path of a PCI function in NARF's PCI sysfs layout
/// (`pci<domain>:<bus>/<domain>:<bus>:<dev>.<fn>`), the parent of its DDC
/// adapters. `None` for a non-PCI device.
pub fn pci_parent(device: &narf_bus::BusDevice) -> Option<String> {
    match device.kind {
        narf_bus::BusKind::Pcie { addr, .. } => Some(format!(
            "pci{:04x}:{:02x}/{:04x}:{:02x}:{:02x}.{}",
            addr.segment, addr.bus, addr.segment, addr.bus, addr.device, addr.function
        )),
        _ => None,
    }
}

/// A display driver's bus as the I2C core has it. A transfer comes from
/// i2c-dev, a sensor or an input driver, each with the rights of its own
/// domain and with buffers in its own memory, while the engine behind the
/// bus is the graphics domain's. So a transfer runs in the graphics domain,
/// on shared copies of the messages.
struct GraphicsBus {
    /// Taken by `drop`, which gives it back inside the graphics domain.
    bus: core::mem::ManuallyDrop<Arc<dyn I2cBus>>,
    name: String,
    adapter_name: String,
    /// The driver has no SMBus algorithm, and leaves it to the core to
    /// emulate one over [`I2cBus::master_xfer`].
    core_smbus: bool,
}

/// One message on its way through the domains.
struct Message {
    addr: u16,
    flags: u16,
    data: Vec<u8>,
}

impl GraphicsBus {
    fn new(bus: Arc<dyn I2cBus>, core_smbus: bool) -> Self {
        let _scope = crate::domain::enter();
        with_shared_alloc(|| Self {
            name: String::from(bus.name()),
            adapter_name: String::from(bus.adapter_name()),
            bus: core::mem::ManuallyDrop::new(bus),
            core_smbus,
        })
    }
}

impl core::fmt::Debug for GraphicsBus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GraphicsBus")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Drop for GraphicsBus {
    fn drop(&mut self) {
        let _scope = crate::domain::enter();
        // SAFETY: dropped once, here, and not used afterwards.
        unsafe { core::mem::ManuallyDrop::drop(&mut self.bus) };
    }
}

#[async_trait]
impl I2cBus for GraphicsBus {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        let mut messages: Vec<Message> = with_shared_alloc(|| {
            ops.iter()
                .map(|op| Message {
                    addr: u16::from(addr),
                    flags: 0,
                    data: match op {
                        I2cOp::Write(data) => data.to_vec(),
                        I2cOp::Read(buf) => alloc::vec![0; buf.len()],
                    },
                })
                .collect()
        });
        let reads: Vec<bool> =
            with_shared_alloc(|| ops.iter().map(|op| matches!(op, I2cOp::Read(_))).collect());
        // Borrowed: a clone would write the driver's own memory from here.
        let bus = &**self.bus;
        let (result, messages) = DomainTask::new(
            async move {
                let mut ops: Vec<I2cOp<'_>> = messages
                    .iter_mut()
                    .zip(&reads)
                    .map(|(message, read)| {
                        if *read {
                            I2cOp::Read(&mut message.data)
                        } else {
                            I2cOp::Write(&message.data)
                        }
                    })
                    .collect();
                let result = bus.transfer(addr, &mut ops).await;
                drop(ops);
                (result, messages)
            },
            crate::domain::GRAPHICS,
        )
        .await;
        for (op, message) in ops.iter_mut().zip(&messages) {
            if let I2cOp::Read(buf) = op {
                buf.copy_from_slice(&message.data);
            }
        }
        result
    }

    async fn master_xfer(&self, msgs: &mut [I2cMsg<'_>]) -> Result<usize, I2cError> {
        let mut messages: Vec<Message> = with_shared_alloc(|| {
            msgs.iter()
                .map(|msg| Message {
                    addr: msg.addr,
                    flags: msg.flags,
                    data: msg.buf.to_vec(),
                })
                .collect()
        });
        // Borrowed: a clone would write the driver's own memory from here.
        let bus = &**self.bus;
        let (result, messages) = DomainTask::new(
            async move {
                let mut msgs: Vec<I2cMsg<'_>> = messages
                    .iter_mut()
                    .map(|message| I2cMsg {
                        addr: message.addr,
                        flags: message.flags,
                        buf: &mut message.data,
                    })
                    .collect();
                let result = bus.master_xfer(&mut msgs).await;
                drop(msgs);
                (result, messages)
            },
            crate::domain::GRAPHICS,
        )
        .await;
        for (msg, message) in msgs.iter_mut().zip(&messages) {
            msg.buf.copy_from_slice(&message.data);
        }
        result
    }

    async fn smbus_xfer(&self, addr: u8, op: SmbusOp<'_>) -> Result<(), I2cError> {
        if self.core_smbus {
            return Err(I2cError::Unsupported);
        }
        smbus::emulate(self, addr, op).await
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    fn sysfs_parent(&self) -> Option<String> {
        let _scope = crate::domain::enter();
        with_shared_alloc(|| self.bus.sysfs_parent())
    }

    fn functionality(&self) -> I2cFunc {
        let _scope = crate::domain::enter();
        self.bus.functionality()
    }

    fn linux_errno(&self, e: I2cError) -> i32 {
        let _scope = crate::domain::enter();
        self.bus.linux_errno(e)
    }
}

/// Adapters registered per card, keyed by the card's BAR physical address.
static CARDS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, Arc<I2cAdapter>)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `i2c_add_adapter` for one DDC bus of card `card`. `None` when a bus with
/// the same registry key ([`I2cBus::name`]) is already registered: a
/// re-probe of the same card keeps its first adapters.
pub fn register(card: u64, bus: Arc<dyn I2cBus>) -> Option<Arc<I2cAdapter>> {
    add(card, GraphicsBus::new(bus, false))
}

/// [`register`] for a bus whose driver leaves SMBus to the I2C core (a DP AUX
/// channel's).
pub(crate) fn register_core_smbus(card: u64, bus: Arc<dyn I2cBus>) -> Option<Arc<I2cAdapter>> {
    add(card, GraphicsBus::new(bus, true))
}

fn add(card: u64, bus: GraphicsBus) -> Option<Arc<I2cAdapter>> {
    let adapter = registry::add_adapter(shared_arc(bus))?;
    CARDS.lock().push((card, adapter.clone()));
    Some(adapter)
}

/// `i2c_del_adapter` for every DDC bus of `card` (driver remove), its DP
/// AUX channels' (`drm_dp_aux_unregister`) included.
pub fn unregister_card(card: u64) -> usize {
    let aux = crate::drm_dp_helper::unregister_card(card);
    let gone: Vec<Arc<I2cAdapter>> = {
        let mut cards = CARDS.lock();
        let mut gone = Vec::new();
        cards.retain(|(key, adapter)| {
            if *key == card {
                gone.push(adapter.clone());
                false
            } else {
                true
            }
        });
        gone
    };
    for adapter in &gone {
        drop_connector_ddc(adapter);
        registry::del_adapter(adapter);
    }
    aux + gone.len()
}

/// `i2c_del_adapter` for one adapter of a card (a DP AUX channel going
/// away). Its connector `ddc` links go with it.
pub fn unregister(adapter: &Arc<I2cAdapter>) -> bool {
    CARDS.lock().retain(|(_, a)| !Arc::ptr_eq(a, adapter));
    drop_connector_ddc(adapter);
    registry::del_adapter(adapter)
}

/// The DDC adapters registered for `card`, in registration order.
pub fn adapters_of(card: u64) -> Vec<Arc<I2cAdapter>> {
    CARDS
        .lock()
        .iter()
        .filter(|(key, _)| *key == card)
        .map(|(_, a)| a.clone())
        .collect()
}

/// Each connector's DDC adapter (`drm_connector_init_with_ddc`'s
/// `connector->ddc`), by DRM card index and connector id.
static CONNECTOR_DDC: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u32, u32, Arc<I2cAdapter>)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Record `adapter` as the DDC bus of connector `connector` of DRM card
/// `card` and link it from the connector's sysfs device (`ddc`), now or
/// when the device is created.
pub fn set_connector_ddc(card: u32, connector: u32, adapter: Arc<I2cAdapter>) {
    {
        let mut table = CONNECTOR_DDC.lock();
        table.retain(|(c, k, _)| (*c, *k) != (card, connector));
        table.push((card, connector, adapter));
    }
    crate::drm_connector_sysfs::ddc_changed(card, connector);
}

/// The DDC adapter of connector `connector` of DRM card `card`, while it
/// is registered.
pub fn connector_ddc(card: u32, connector: u32) -> Option<Arc<I2cAdapter>> {
    CONNECTOR_DDC
        .lock()
        .iter()
        .find(|(c, k, a)| (*c, *k) == (card, connector) && a.is_live())
        .map(|(_, _, a)| a.clone())
}

/// Forget the connectors' links to `adapter` (it is being deleted).
fn drop_connector_ddc(adapter: &Arc<I2cAdapter>) {
    let gone: Vec<(u32, u32)> = {
        let mut table = CONNECTOR_DDC.lock();
        let gone = table
            .iter()
            .filter(|(_, _, a)| Arc::ptr_eq(a, adapter))
            .map(|(c, k, _)| (*c, *k))
            .collect();
        table.retain(|(_, _, a)| !Arc::ptr_eq(a, adapter));
        gone
    };
    for (card, connector) in gone {
        crate::drm_connector_sysfs::ddc_changed(card, connector);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "drm_i2c_tests.rs"]
mod tests;
