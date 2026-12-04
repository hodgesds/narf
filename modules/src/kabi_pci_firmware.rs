// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bounded firmware queries for an exact module-owned PCI function.
//! AML runs through the delegated Power facade, outside the bus context lock.
use alloc::vec::Vec;
use narf_bus::{BusDeviceCap, BusKind};
use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_power::pci_firmware::{MetadataError, PciDsm, PciMetadata, PciMetadataKey};

use crate::kabi_pci_firmware_abi as abi;

#[cfg(feature = "firmware-test")]
#[path = "kabi_pci_firmware_tests.rs"]
mod tests;

struct DeviceOp<F>(F);
impl<F: FnOnce() -> T, T> CapOp<BusDeviceCap, Write> for DeviceOp<F> {
    type Output = T;
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<T, CapError> {
        Ok((self.0)())
    }
}

fn errno(error: MetadataError) -> i32 {
    match error {
        MetadataError::Authority => -13,
        MetadataError::Unavailable => -19,
        MetadataError::Ambiguous => -76,
        MetadataError::Firmware => -5,
    }
}

fn key(key: u32) -> Option<PciMetadataKey> {
    Some(match key {
        1 => PciMetadataKey::Wrds,
        2 => PciMetadataKey::Ewrd,
        3 => PciMetadataKey::Wgds,
        4 => PciMetadataKey::Ppag,
        5 => PciMetadataKey::Wtas,
        6 => PciMetadataKey::Wrdd,
        7 => PciMetadataKey::Splc,
        8 => PciMetadataKey::Eckv,
        9 => PciMetadataKey::Wbem,
        10 => PciMetadataKey::Dsbr,
        11 => PciMetadataKey::Glai,
        12 => PciMetadataKey::Wpfc,
        _ => return None,
    })
}

/// Validate all recursive bounds before using the existing AML quad encoder.
fn encode(value: &narf_aml::Value) -> Result<Vec<u8>, i32> {
    fn budget(
        v: &narf_aml::Value,
        depth: usize,
        nodes: &mut usize,
        payload: &mut usize,
    ) -> Result<(), i32> {
        *nodes += 1;
        if depth > abi::MAX_DEPTH || *nodes > abi::MAX_NODES {
            return Err(-7);
        }
        match v {
            narf_aml::Value::Integer(_) => (),
            narf_aml::Value::String(s) => *payload = payload.checked_add(s.len()).ok_or(-7)?,
            narf_aml::Value::Buffer(b) => *payload = payload.checked_add(b.len()).ok_or(-7)?,
            narf_aml::Value::Package(children) => {
                if children.len() > abi::MAX_NODES - *nodes {
                    return Err(-7);
                }
                for child in children {
                    budget(child, depth + 1, nodes, payload)?;
                }
            }
        }
        if *payload > abi::MAX_PAYLOAD {
            return Err(-7);
        }
        Ok(())
    }
    budget(value, 0, &mut 0, &mut 0)?;
    let mut bytes = alloc::vec![0; crate::kabi_platform::encoded_aml_len(value)];
    crate::kabi_platform::encode_aml_result(value, &mut bytes)?;
    Ok(bytes)
}

/// A query result retains its original endpoint grant until publication.
#[derive(Debug)]
pub struct Response {
    owner: u64,
    token: u64,
    cap: Cap<BusDeviceCap, Write>,
    bytes: Vec<u8>,
}

/// Execute one fixed operation. Absence is an empty response; authority and
/// firmware failures remain errors. Must run in task context, with no IRQ lock.
pub fn query(owner: u64, token: u64, source: u32, selector: u32) -> Result<Response, i32> {
    let variable = match source {
        abi::ACPI if key(selector).is_some() => None,
        abi::DSM_INTEL_WIFI if selector <= u8::MAX as u32 => None,
        abi::UEFI => Some(
            *abi::VARIABLES
                .get(selector.checked_sub(1).ok_or(-22)? as usize)
                .ok_or(-22)?,
        ),
        _ => return Err(-22),
    };
    let (device, cap) = narf_bus::driver_match::module_pci_device(owner, token).ok_or(-19)?;
    if !matches!(device.kind, BusKind::Pcie { .. }) {
        return Err(-19);
    }
    let bytes = if let Some((name, guid)) = variable {
        use narf_efi::runtime::EfiGuid;
        let guid = match guid {
            abi::Guid::Wifi => EfiGuid::new(
                0x92da_af2f,
                0xc02b,
                0x455b,
                [0xb2, 0xec, 0xf5, 0xa3, 0x59, 0x4f, 0x4a, 0xea],
            ),
            abi::Guid::WifiBt => EfiGuid::new(
                0xe65d_8884,
                0xd4af,
                0x4b20,
                [0x8d, 0x03, 0x77, 0x2e, 0xcc, 0x3d, 0xa5, 0x31],
            ),
        };
        cap.invoke(DeviceOp(|| {
            // SAFETY: fixed catalog name/GUID; caller is in driver task
            // context, never an interrupt handler, as EFI runtime requires.
            let bytes = unsafe { narf_efi::runtime::get_variable(name, &guid) };
            match bytes {
                Ok(bytes) if bytes.len() > abi::MAX_VARIABLE_BYTES => Err(-7),
                Ok(bytes) => Ok(bytes),
                Err(status) if status == narf_efi::runtime::EFI_NOT_FOUND => Ok(Vec::new()),
                Err(_) => Err(-5),
            }
        }))
        .map_err(|_| -13)??
    } else {
        let metadata = PciMetadata::discover(&cap, device).map_err(errno)?;
        let value = if source == abi::ACPI {
            metadata.object(key(selector).ok_or(-22)?)
        } else {
            metadata.dsm(PciDsm::IntelWifi, selector as u8)
        }
        .map_err(errno)?;
        match value {
            Some(value) => encode(&value)?,
            None => Vec::new(),
        }
    };
    Ok(Response {
        owner,
        token,
        cap,
        bytes,
    })
}

impl Response {
    /// Copy only while the same owned endpoint context and grant remain live.
    ///
    /// # Safety
    /// `out` must name `len` writable bytes, `needed` a separate writable
    /// `usize`. Both must remain valid throughout the call.
    pub unsafe fn publish(self, out: *mut u8, len: usize, needed: *mut usize) -> i32 {
        narf_bus::driver_match::module_device_publish(self.owner, self.token, self.cap, || {
            // SAFETY: pointers satisfy the caller's documented contract.
            unsafe { *needed = self.bytes.len() };
            if len < self.bytes.len() {
                return -28;
            }
            // SAFETY: caller provides a writable non-overlapping output;
            // source is kernel-owned and bounded by `len` above.
            unsafe { core::ptr::copy_nonoverlapping(self.bytes.as_ptr(), out, self.bytes.len()) };
            0
        })
        .unwrap_or_else(|errno| errno)
    }
}
