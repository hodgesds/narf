// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/acpi/acpica/exconfig.c (acpi_ex_load_op,
// acpi_ex_load_table_op), exoparg1.c (AML_LOAD_OP in
// acpi_ex_opcode_1A_1T_1R) and exresop.c (ARGI_REGION_OR_BUFFER).
// Linux kernel credits: see LICENSES.md.

//! The `Load` (`0x5B 0x20`) and `LoadTable` (`0x5B 0x1F`) operators; the
//! table list and namespace side is `crate::table_load`.

use alloc::{string::String, vec::Vec};

use super::{
    eval_term_arg, named_object, parse_named_path, parse_target, read_name_string, resolve_name,
    store_named_object, store_target, EvalState, Value,
};
use crate::table_load::{self, TABLE_HEADER_LEN};
use crate::{AmlError, NodeKind, Value as PublicValue};

/// ACPICA's success value for both operators ("-1 (non-zero) indicates
/// success").
const ONES: u64 = u64::MAX;

/// `Load (Object, DDBHandle)`: read the table from a `SystemMemory`
/// OpRegion, a Field or a Buffer, install and load it, store Ones into the
/// target and return it. Any failure aborts the method.
pub(super) fn load(buf: &[u8], cur: &mut usize, state: &mut EvalState) -> Result<Value, AmlError> {
    let source = parse_named_path(buf, cur, state)?;
    let target = parse_target(buf, cur, state)?;
    table_load::load(source_bytes(&source)?)?;
    store_target(target, Value::Integer(ONES), state)?;
    Ok(Value::Integer(ONES))
}

/// `ARGI_REGION_OR_BUFFER`: the source as a byte string.
fn source_bytes(path: &str) -> Result<Vec<u8>, AmlError> {
    let node = crate::find_node(path).ok_or(AmlError::NameNotFound)?;
    match node.kind {
        NodeKind::OpRegion => region_table(path),
        // A Field resolves to its data; one too narrow to be a Buffer is
        // an Integer, which Load refuses.
        NodeKind::Field | NodeKind::Name => match named_object(path)?.snapshot()? {
            PublicValue::Buffer(bytes) => Ok(bytes.into_iter().collect()),
            _ => Err(AmlError::TypeMismatch),
        },
        _ => Err(AmlError::TypeMismatch),
    }
}

/// The table in a `SystemMemory` region: its header first for the length,
/// then the whole table, read through the region (`acpi_ex_region_read`).
/// Like ACPICA, the length is the table's, not the region's.
fn region_table(path: &str) -> Result<Vec<u8>, AmlError> {
    let region = crate::oregion::region_for(path).ok_or(AmlError::FieldAccess)?;
    if region.space != crate::oregion::RegionSpace::SystemMemory {
        return Err(AmlError::TypeMismatch);
    }
    let mut header = [0u8; TABLE_HEADER_LEN];
    if !crate::oregion::read_system_memory(region.offset, &mut header) {
        return Err(AmlError::FieldAccess);
    }
    let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if length < TABLE_HEADER_LEN {
        return Err(AmlError::TableLoad);
    }
    // Firmware-declared lengths never size an allocation beyond what the
    // AML store could take (SEC-F4).
    if length > crate::MAX_AML_STORE_BYTES {
        return Err(AmlError::AmlStoreFull);
    }
    let mut table = alloc::vec![0u8; length];
    if !crate::oregion::read_system_memory(region.offset, &mut table) {
        return Err(AmlError::FieldAccess);
    }
    Ok(table)
}

/// `LoadTable (Signature, OEMID, OEMTableID, RootPath, ParameterPath,
/// ParameterData)`: load a firmware (or already installed) table found by
/// its IDs under `RootPath` (default the root), then store `ParameterData`
/// into `ParameterPath` if given. Returns Ones, or Zero when no table
/// matches.
pub(super) fn load_table(
    buf: &[u8],
    cur: &mut usize,
    state: &mut EvalState,
) -> Result<Value, AmlError> {
    let mut strings: [Vec<u8>; 5] = Default::default();
    for s in &mut strings {
        *s = string_operand(eval_term_arg(buf, cur, state)?)?;
    }
    let data = eval_term_arg(buf, cur, state)?;
    let [signature, oem_id, oem_table_id, root_path, parameter_path] = strings;
    let serial = table_load::serialize()?;
    let Some(found) = table_load::find(&signature, &oem_id, &oem_table_id)? else {
        return Ok(Value::Integer(0));
    };
    let parent = if root_path.is_empty() {
        String::from("\\")
    } else {
        resolve_string_path(&root_path, &state.scope)?
    };
    let parameter = if parameter_path.is_empty() {
        None
    } else {
        // A relative ParameterPath starts from the RootPath node.
        let start = match parameter_path[0] {
            b'\\' | b'^' => state.scope.clone(),
            _ => narf_lib::tcb_arena::TcbString::copy_from_str(&parent),
        };
        Some(resolve_string_path(&parameter_path, &start)?)
    };
    let mark = table_load::load_found(found, &parent)?;
    if let Some(path) = parameter {
        if let Err(e) = store_named_object(&path, data) {
            table_load::unload(found, mark);
            return Err(e);
        }
    }
    drop(serial);
    table_load::loaded_table();
    Ok(Value::Integer(ONES))
}

/// `ARGI_STRING`. LINUX-GAP: ACPICA converts an Integer or Buffer operand
/// to a hex string first; NARF accepts only a String.
fn string_operand(v: Value) -> Result<Vec<u8>, AmlError> {
    match v.snapshot()? {
        PublicValue::String(s) => Ok(s.into_bytes().into_iter().collect()),
        _ => Err(AmlError::TypeMismatch),
    }
}

/// `acpi_ns_get_node_unlocked(start, path, ACPI_NS_SEARCH_PARENT)` for a
/// path given as a String: encode it as a NameString and resolve it the
/// way a NameString operand resolves.
fn resolve_string_path(path: &[u8], scope: &str) -> Result<String, AmlError> {
    let mut aml = Vec::new();
    let mut rest = path;
    while let Some((&c, tail)) = rest.split_first() {
        if c != b'\\' && c != b'^' {
            break;
        }
        aml.push(c);
        rest = tail;
    }
    let segs: Vec<&[u8]> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split(|&c| c == b'.').collect()
    };
    if segs.iter().any(|s| s.is_empty() || s.len() > 4) {
        return Err(AmlError::BadNameSegment);
    }
    match segs.len() {
        0 => aml.push(0x00),
        1 => {}
        2 => aml.push(0x2E),
        n => {
            aml.push(0x2F);
            aml.push(u8::try_from(n).map_err(|_| AmlError::BadNameSegment)?);
        }
    }
    for seg in &segs {
        aml.extend_from_slice(seg);
        aml.extend(core::iter::repeat_n(b'_', 4 - seg.len()));
    }
    let relative = !matches!(aml.first(), Some(b'\\' | b'^'));
    let mut cur = 0;
    let name = read_name_string(&aml, &mut cur, if relative { "\\" } else { scope })?;
    if segs.is_empty() {
        return Ok(name);
    }
    let lookup = if relative {
        name.trim_start_matches('\\')
    } else {
        &name
    };
    resolve_name(lookup, scope)
        .map(|node| node.path.to_string())
        .ok_or(AmlError::NameNotFound)
}
