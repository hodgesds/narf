// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/dsobject.c::acpi_ds_init_object_from_op is the
//! deferred-region semantic reference. This scoped test-state save/restore
//! helper is NARF-specific test infrastructure, not Linux-derived code.

#[derive(Debug)]
pub(crate) struct TestRegions {
    regions: crate::shared::SharedVec<super::OpRegionInfo>,
    fields: crate::shared::SharedVec<super::FieldInfo>,
    deferred: crate::shared::SharedVec<super::RegionArgs>,
    connections:
        crate::shared::SharedVec<(crate::shared::SharedString, super::FieldConnectionInfo)>,
    gpio_handler: Option<(super::GpioRegionHandler, narf_lib::id::DomainId)>,
    attribs: crate::shared::SharedVec<(crate::shared::SharedString, super::FieldAccessAttrib)>,
    smbus_handler: Option<(super::SerialRegionHandler, narf_lib::id::DomainId)>,
    ipmi_handler: Option<(super::SerialRegionHandler, narf_lib::id::DomainId)>,
    pcc_handler: Option<(super::PccRegionHandler, narf_lib::id::DomainId)>,
    pcc_buffers:
        crate::shared::SharedVec<(crate::shared::SharedString, crate::shared::SharedVec<u8>)>,
}

impl TestRegions {
    pub(crate) fn capture() -> Self {
        Self {
            regions: core::mem::replace(&mut *super::REGIONS.lock(), crate::shared::shared_vec()),
            fields: core::mem::replace(&mut *super::FIELDS.lock(), crate::shared::shared_vec()),
            deferred: core::mem::replace(
                &mut *super::DEFERRED_REGIONS.lock(),
                crate::shared::shared_vec(),
            ),
            connections: core::mem::replace(
                &mut *super::FIELD_CONNECTIONS.lock(),
                crate::shared::shared_vec(),
            ),
            gpio_handler: super::GPIO_REGION_HANDLER.lock().take(),
            attribs: core::mem::replace(
                &mut *super::FIELD_ATTRIBS.lock(),
                crate::shared::shared_vec(),
            ),
            smbus_handler: super::SMBUS_REGION_HANDLER.lock().take(),
            ipmi_handler: super::IPMI_REGION_HANDLER.lock().take(),
            pcc_handler: super::PCC_REGION_HANDLER.lock().take(),
            pcc_buffers: core::mem::replace(
                &mut *super::PCC_BUFFERS.lock(),
                crate::shared::shared_vec(),
            ),
        }
    }
}

impl Drop for TestRegions {
    fn drop(&mut self) {
        core::mem::swap(&mut *super::REGIONS.lock(), &mut self.regions);
        core::mem::swap(&mut *super::FIELDS.lock(), &mut self.fields);
        core::mem::swap(&mut *super::DEFERRED_REGIONS.lock(), &mut self.deferred);
        core::mem::swap(&mut *super::FIELD_CONNECTIONS.lock(), &mut self.connections);
        *super::GPIO_REGION_HANDLER.lock() = self.gpio_handler;
        core::mem::swap(&mut *super::FIELD_ATTRIBS.lock(), &mut self.attribs);
        *super::SMBUS_REGION_HANDLER.lock() = self.smbus_handler;
        *super::IPMI_REGION_HANDLER.lock() = self.ipmi_handler;
        *super::PCC_REGION_HANDLER.lock() = self.pcc_handler;
        core::mem::swap(&mut *super::PCC_BUFFERS.lock(), &mut self.pcc_buffers);
    }
}
