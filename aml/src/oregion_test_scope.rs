// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/dsobject.c::acpi_ds_init_object_from_op is the
//! deferred-region semantic reference. This scoped test-state save/restore
//! helper is NARF-specific test infrastructure, not Linux-derived code.

#[derive(Debug)]
pub(crate) struct TestRegions {
    regions: narf_lib::tcb_arena::TcbVec<super::OpRegionInfo>,
    fields: narf_lib::tcb_arena::TcbVec<super::FieldInfo>,
    deferred: narf_lib::tcb_arena::TcbVec<super::RegionArgs>,
    connections:
        narf_lib::tcb_arena::TcbVec<(narf_lib::tcb_arena::TcbString, super::FieldConnectionInfo)>,
    gpio_handler: Option<(super::GpioRegionHandler, narf_lib::id::DomainId)>,
    attribs:
        narf_lib::tcb_arena::TcbVec<(narf_lib::tcb_arena::TcbString, super::FieldAccessAttrib)>,
    smbus_handler: Option<(super::SerialRegionHandler, narf_lib::id::DomainId)>,
    ipmi_handler: Option<(super::SerialRegionHandler, narf_lib::id::DomainId)>,
    pcc_handler: Option<(super::PccRegionHandler, narf_lib::id::DomainId)>,
    pcc_buffers: narf_lib::tcb_arena::TcbVec<(
        narf_lib::tcb_arena::TcbString,
        narf_lib::tcb_arena::TcbVec<u8>,
    )>,
}

impl TestRegions {
    pub(crate) fn capture() -> Self {
        Self {
            regions: core::mem::replace(
                &mut *super::REGIONS.lock(),
                narf_lib::tcb_arena::TcbVec::new(),
            ),
            fields: core::mem::replace(
                &mut *super::FIELDS.lock(),
                narf_lib::tcb_arena::TcbVec::new(),
            ),
            deferred: core::mem::replace(
                &mut *super::DEFERRED_REGIONS.lock(),
                narf_lib::tcb_arena::TcbVec::new(),
            ),
            connections: core::mem::replace(
                &mut *super::FIELD_CONNECTIONS.lock(),
                narf_lib::tcb_arena::TcbVec::new(),
            ),
            gpio_handler: super::GPIO_REGION_HANDLER.lock().take(),
            attribs: core::mem::replace(
                &mut *super::FIELD_ATTRIBS.lock(),
                narf_lib::tcb_arena::TcbVec::new(),
            ),
            smbus_handler: super::SMBUS_REGION_HANDLER.lock().take(),
            ipmi_handler: super::IPMI_REGION_HANDLER.lock().take(),
            pcc_handler: super::PCC_REGION_HANDLER.lock().take(),
            pcc_buffers: core::mem::replace(
                &mut *super::PCC_BUFFERS.lock(),
                narf_lib::tcb_arena::TcbVec::new(),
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
