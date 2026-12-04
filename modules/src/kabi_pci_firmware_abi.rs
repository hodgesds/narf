// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-free wire format for `narf_pci_firmware_query`.
//! Selectors are fixed firmware operations, never arbitrary AML paths or EFI names.
use alloc::{string::String, vec::Vec};

pub const ACPI: u32 = 1;
pub const DSM_INTEL_WIFI: u32 = 2;
pub const UEFI: u32 = 3;
pub const MAX_NODES: usize = 256;
pub const MAX_DEPTH: usize = 4;
pub const MAX_PAYLOAD: usize = 4096;
pub const QUAD: usize = 32;
pub const MAX_AML_BYTES: usize = MAX_NODES * QUAD + MAX_PAYLOAD;
pub const MAX_VARIABLE_BYTES: usize = 64 * 1024;

/// EFI GUID selector used only by the fixed variable catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guid {
    Wifi,
    WifiBt,
}

/// `key - 1` indexes this stable catalog. The GUID is part of each entry.
pub const VARIABLES: [(&str, Guid); 17] = [
    ("UefiCnvWlanSarGeoOffsetMapping", Guid::Wifi),
    ("UefiCnvCommonSTEP", Guid::WifiBt),
    ("CnvUefiWlanUATS", Guid::Wifi),
    ("UefiCnvWlanWRDS", Guid::Wifi),
    ("UefiCnvWlanEWRD", Guid::Wifi),
    ("UefiCnvWlanWGDS", Guid::Wifi),
    ("UefiCnvWlanPPAG", Guid::Wifi),
    ("UefiCnvWlanWTAS", Guid::Wifi),
    ("UefiCnvWlanSPLC", Guid::Wifi),
    ("UefiCnvWlanWRDD", Guid::Wifi),
    ("UefiCnvCommonECKV", Guid::WifiBt),
    ("UefiCnvWlanGeneralCfg", Guid::Wifi),
    ("UefiCnvWlanWBEM", Guid::Wifi),
    ("UefiCnvWlanPuncturing", Guid::Wifi),
    ("UefiCnvCommonDSBR", Guid::WifiBt),
    ("WPFC", Guid::Wifi),
    ("CnvUefiWlanUNEB", Guid::Wifi),
];

/// The module's owned AML value. No kernel Rust layout crosses the ABI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Integer(u64),
    String(String),
    Buffer(Vec<u8>),
    Package(Vec<Value>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError;

fn word(bytes: &[u8], at: usize) -> Result<u64, DecodeError> {
    let end = at.checked_add(8).ok_or(DecodeError)?;
    Ok(u64::from_le_bytes(
        bytes
            .get(at..end)
            .ok_or(DecodeError)?
            .try_into()
            .map_err(|_| DecodeError)?,
    ))
}

/// Decode canonical preorder 32-byte quads followed by contiguous payload.
/// Package child counts bound recursion before allocation. EWRD needs more
/// than the generic platform KABI's 64 nodes, hence this separate budget.
pub fn decode(bytes: &[u8]) -> Result<Value, DecodeError> {
    if bytes.len() > MAX_AML_BYTES {
        return Err(DecodeError);
    }
    fn visit(bytes: &[u8], node: &mut usize, depth: usize) -> Result<(), DecodeError> {
        if depth > MAX_DEPTH || *node >= MAX_NODES {
            return Err(DecodeError);
        }
        let at = *node * QUAD;
        let tag = word(bytes, at)?;
        let integer = word(bytes, at + 8)?;
        let offset = word(bytes, at + 16)?;
        let len = word(bytes, at + 24)?;
        *node += 1;
        match tag {
            0 if offset == 0 && len == 0 => Ok(()),
            1 | 2 if integer == 0 => Ok(()),
            3 if integer == 0 && len == 0 && offset <= (MAX_NODES - *node) as u64 => {
                for _ in 0..offset {
                    visit(bytes, node, depth + 1)?;
                }
                Ok(())
            }
            _ => Err(DecodeError),
        }
    }
    let mut nodes = 0;
    visit(bytes, &mut nodes, 0)?;
    let base = nodes * QUAD;
    let payload = bytes.get(base..).ok_or(DecodeError)?;
    if payload.len() > MAX_PAYLOAD {
        return Err(DecodeError);
    }
    fn build(
        bytes: &[u8],
        payload: &[u8],
        node: &mut usize,
        pos: &mut usize,
    ) -> Result<Value, DecodeError> {
        let at = *node * QUAD;
        let tag = word(bytes, at)?;
        let integer = word(bytes, at + 8)?;
        let offset = word(bytes, at + 16)? as usize;
        let len = word(bytes, at + 24)? as usize;
        *node += 1;
        Ok(match tag {
            0 => Value::Integer(integer),
            1 | 2 => {
                if offset != *pos {
                    return Err(DecodeError);
                }
                let end = pos.checked_add(len).ok_or(DecodeError)?;
                let data = payload.get(*pos..end).ok_or(DecodeError)?;
                *pos = end;
                if tag == 1 {
                    Value::String(String::from(
                        core::str::from_utf8(data).map_err(|_| DecodeError)?,
                    ))
                } else {
                    Value::Buffer(data.to_vec())
                }
            }
            3 => {
                let mut children = Vec::with_capacity(offset);
                for _ in 0..offset {
                    children.push(build(bytes, payload, node, pos)?);
                }
                Value::Package(children)
            }
            _ => return Err(DecodeError),
        })
    }
    let mut node = 0;
    let mut pos = 0;
    let result = build(bytes, payload, &mut node, &mut pos)?;
    if node != nodes || pos != payload.len() {
        return Err(DecodeError);
    }
    Ok(result)
}

/// Issue exactly one KABI query with a full bounded output buffer.
/// Sizing/retry would execute AML methods (and their side effects) twice.
pub fn fetch(
    source: u32,
    read: impl FnOnce(*mut u8, usize, *mut usize) -> i32,
) -> Result<Option<Vec<u8>>, i32> {
    let max = match source {
        ACPI | DSM_INTEL_WIFI => MAX_AML_BYTES,
        UEFI => MAX_VARIABLE_BYTES,
        _ => return Err(-22),
    };
    let mut bytes = alloc::vec![0; max];
    let mut needed = 0;
    let rc = read(bytes.as_mut_ptr(), bytes.len(), &mut needed);
    if rc != 0 {
        return Err(rc);
    }
    if needed > bytes.len() {
        return Err(-5);
    }
    bytes.truncate(needed);
    Ok((needed != 0).then_some(bytes))
}
