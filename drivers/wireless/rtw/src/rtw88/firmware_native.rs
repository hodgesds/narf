// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! One retained cold-power RTL8822CE capability and firmware continuation.
use super::{
    firmware_lifecycle::{Lifecycle, Status},
    firmware_transport::{Error, Info},
    pci_firmware::{self, Transport},
};
use alloc::sync::Arc;
use narf_bus::{BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
pub(super) struct Firmware {
    device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    mmio: MmioRegion,
    factory: super::efuse::Factory,
    lifecycle: Arc<Lifecycle<Transport>>,
}
impl core::fmt::Debug for Firmware {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rtw8822ceFirmwareOwner")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}
impl Firmware {
    /// # Safety
    /// These identify the same exclusively owned function immediately after
    /// successful chip/cut cold power and factory EFUSE, with BME/IRQs parked.
    /// No other native/firmware owner may run over this retained function.
    pub(super) unsafe fn new(
        device: BusDevice,
        cap: Cap<BusDeviceCap, Write>,
        mmio: MmioRegion,
        factory: super::efuse::Factory,
    ) -> Self {
        Self {
            device,
            cap,
            mmio,
            factory,
            lifecycle: Arc::new(Lifecycle::new(device.id.device)),
        }
    }
    pub(super) fn status(&self) -> Status {
        self.lifecycle.status()
    }
    pub(super) fn lifecycle(&self) -> Arc<Lifecycle<Transport>> {
        self.lifecycle.clone()
    }
    pub(super) fn factory(&self) -> &super::efuse::Factory {
        &self.factory
    }
    pub(super) async fn initialize_registered(&self) -> Result<Info, Error> {
        self.lifecycle
            .initialize_registered(|| {
                // SAFETY: constructor retained the exact exclusive post-cold-power
                // ownership; Lifecycle invokes this factory at most once.
                unsafe { pci_firmware::allocate(self.device, self.cap, self.mmio) }
            })
            .await
    }
    pub(super) async fn prepare_mac(&self) -> Result<super::mac::Info, Error> {
        self.lifecycle.prepare_mac().await
    }
    pub(super) async fn prepare_phy_tables(&self) -> Result<super::phy::Info, Error> {
        self.lifecycle.prepare_phy_tables(&self.factory).await
    }
    pub(super) async fn qualify_board(&self) -> Result<super::power_policy::Permission, Error> {
        let domain = narf_wireless::reg::db::ensure_domain()
            .map_err(|_| Error::Power(super::power_policy::Error::Policy))?;
        self.lifecycle.qualify_board(&self.factory, &domain).await
    }
    pub(super) async fn prepare_radio(
        &self,
        permission: super::power_policy::Permission,
    ) -> Result<super::radio::Info, Error> {
        // The lifecycle/radio chain's fused poll frame is 8232 bytes on
        // the branch (budget 8192): the 3424-byte prepare future plus the
        // inlined preflight/calibration temporaries below it. Heap-retain
        // the chain out of line, as the rtw89 bootstrap does for its
        // (larger, 5048-byte) radio futures. Bring-up only, not a fast
        // path, so the one heap future per radio prepare is negligible.
        crate::future_heap::build(|| self.lifecycle.prepare_radio(&self.factory, permission)).await
    }
}
