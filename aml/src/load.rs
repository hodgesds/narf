//! Table-load decoding and explicitly requested device-local Name assignments.
//! No deferred table statement is executed automatically. A selected driver
//! may copy scalar/reference values only into its own declared Name objects.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/psargs.c::{acpi_ps_get_next_package_end,
//! acpi_ps_get_next_namestring} and nssearch.c::acpi_ns_search_parent_tree
//! are parser/scope design references. The explicit driver-selected Name-copy
//! policy is NARF-specific; it is not ACPICA module-level code execution.

use crate::{AmlError, NodeKind, Parser, Value, NAMESPACE};
use alloc::vec::Vec;
use core::ops::Range;

#[derive(Clone, Debug)]
pub(crate) struct Guard {
    pub bytes: Range<usize>,
    pub inverted: bool,
}
/// Arena-backed: kept in the namespace's load-assignment table
/// across domains (table load writes, driver-selected name
/// preparation reads).
#[derive(Clone, Debug)]
pub(crate) struct Assignment {
    pub scope: narf_lib::tcb_arena::TcbString,
    pub source: Range<usize>,
    pub target: narf_lib::tcb_arena::TcbString,
    pub guards: narf_lib::tcb_arena::TcbVec<Guard>,
}

/// Skip an encoded operand without executing it or accessing hardware.
pub(crate) fn skip_arg(
    p: &mut Parser<'_>,
    end: usize,
    scope: &str,
    depth: u32,
) -> Result<(), AmlError> {
    if depth >= crate::MAX_EVAL_NESTING {
        return Err(AmlError::RecursionDepthExceeded);
    }
    if p.pos >= end || end > p.buf.len() {
        return Err(AmlError::Truncated);
    }
    let op = p.read_u8()?;
    let args = match op {
        0x00 | 0x01 | 0xff | 0x60..=0x6e => 0,
        0x0a => {
            p.skip(1)?;
            0
        }
        0x0b => {
            p.skip(2)?;
            0
        }
        0x0c => {
            p.skip(4)?;
            0
        }
        0x0e => {
            p.skip(8)?;
            0
        }
        0x0d => {
            while p.pos < end && p.read_u8()? != 0 {}
            if p.buf[p.pos - 1] != 0 {
                return Err(AmlError::Truncated);
            }
            0
        }
        0x11..=0x13 => {
            let start = p.pos;
            let len = crate::read_pkg_length(p)?;
            p.pos = start
                .checked_add(len)
                .filter(|v| *v >= p.pos && *v <= end)
                .ok_or(AmlError::OutOfPkg)?;
            0
        }
        0x75 | 0x76 | 0x71 | 0x83 | 0x87 | 0x8e | 0x92 => 1,
        0x70 | 0x80..=0x82 | 0x86 | 0x90 | 0x91 | 0x93..=0x99 | 0x9d => 2,
        0x72..=0x74 | 0x77 | 0x79..=0x7f | 0x84 | 0x85 | 0x88 | 0x9c => 3,
        0x78 | 0x9e => 4,
        0x5b => match p.read_u8()? {
            0x12 => 2,
            0x21 | 0x22 => 1,
            0x30 | 0x31 | 0x33 => 0,
            _ => return Err(AmlError::UnsupportedOpcode),
        },
        b if crate::is_parse_name_lead(b) => {
            p.pos -= 1;
            let relative = !matches!(p.peek(), Some(b'\\' | b'^'));
            let name = crate::read_name_string(p, if relative { "\\" } else { scope })?;
            let lookup = if relative {
                name.trim_start_matches('\\')
            } else {
                &name
            };
            let node = reference(lookup, scope);
            if let Some(node) = node.filter(|n| n.kind == NodeKind::Method) {
                usize::from(node.method_flags & 7)
            } else {
                match lookup.trim_start_matches('\\').trim_end_matches('_') {
                    "_OSI" => 1,
                    "_DSM" => 4,
                    "_PIC" => 1,
                    _ => 0,
                }
            }
        }
        _ => return Err(AmlError::UnsupportedOpcode),
    };
    for _ in 0..args {
        skip_arg(p, end, scope, depth + 1)?;
    }
    if p.pos > end {
        return Err(AmlError::OutOfPkg);
    }
    Ok(())
}

fn reference(name: &str, scope: &str) -> Option<crate::AmlNode> {
    if name.starts_with('\\') {
        return crate::find_node(name);
    }
    let mut scope = alloc::string::String::from(scope);
    loop {
        let path = if scope == "\\" {
            alloc::format!("\\{name}")
        } else {
            alloc::format!("{scope}.{name}")
        };
        if let Some(node) = crate::find_node(&path) {
            return Some(node);
        }
        if scope == "\\" {
            return None;
        }
        scope.truncate(scope.rfind('.').unwrap_or(1));
    }
}

pub(crate) fn bytes(range: &Range<usize>) -> Result<Vec<u8>, AmlError> {
    let len = range
        .end
        .checked_sub(range.start)
        .ok_or(AmlError::Truncated)?;
    if len > crate::aml_remaining_len(range.start) {
        return Err(AmlError::Truncated);
    }
    let mut bytes = alloc::vec![0;len];
    if crate::copy_aml_bytes(range.start, &mut bytes) != len {
        return Err(AmlError::Truncated);
    }
    Ok(bytes)
}

/// Called only by a driver selecting this exact device. Sources are a scalar
/// literal or a non-method Name/Field reference. Destinations must already be
/// Name objects directly in that same scope; never hardware fields or methods.
pub(crate) fn prepare_names(path: &str) -> Result<(), AmlError> {
    let work: Vec<_> = NAMESPACE
        .lock()
        .load_assignments
        .iter()
        .filter(|a| a.scope.as_str() == path && a.guards.is_empty())
        .cloned()
        .collect();
    for assignment in work {
        let target = crate::find_node(assignment.target.as_str()).ok_or(AmlError::NameNotFound)?;
        if target.kind != NodeKind::Name
            || assignment.target.rsplit_once('.').map(|v| v.0) != Some(path)
        {
            return Err(AmlError::TypeMismatch);
        }
        let source = bytes(&assignment.source)?;
        if source
            .first()
            .copied()
            .is_some_and(crate::is_parse_name_lead)
        {
            let mut p = Parser::new(&source);
            let relative = !matches!(p.peek(), Some(b'\\' | b'^'));
            let name = crate::read_name_string(&mut p, if relative { "\\" } else { path })?;
            let name = if relative {
                name.trim_start_matches('\\')
            } else {
                &name
            };
            let node = reference(name, path).ok_or(AmlError::NameNotFound)?;
            if !matches!(
                node.kind,
                NodeKind::Name | NodeKind::Field | NodeKind::BufferField
            ) {
                return Err(AmlError::TypeMismatch);
            }
            if p.pos != source.len() {
                return Err(AmlError::OutOfPkg);
            }
        } else if !matches!(
            source.first(),
            Some(0x00 | 0x01 | 0xff | 0x0a..=0x0c | 0x0e)
        ) {
            return Err(AmlError::UnsupportedOpcode);
        }
        let Value::Integer(value) = crate::eval::load_argument(&source, path)? else {
            return Err(AmlError::TypeMismatch);
        };
        crate::update_name_value(assignment.target.as_str(), crate::NameValue::Integer(value));
    }
    Ok(())
}

/// Interpret only literal/logical _OSI policy data when a Name is actually
/// queried. This never executes a table statement, a firmware method or I/O.
fn osi_condition(buf: &[u8], cur: &mut usize, depth: u32) -> Result<bool, AmlError> {
    if depth >= crate::MAX_EVAL_NESTING {
        return Err(AmlError::RecursionDepthExceeded);
    }
    let op = *buf.get(*cur).ok_or(AmlError::Truncated)?;
    *cur += 1;
    match op {
        0 => Ok(false),
        1 | 0xff => Ok(true),
        0x92 => Ok(!osi_condition(buf, cur, depth + 1)?),
        0x90 | 0x91 | 0x93 => {
            let a = osi_condition(buf, cur, depth + 1)?;
            let b = osi_condition(buf, cur, depth + 1)?;
            Ok(match op {
                0x90 => a && b,
                0x91 => a || b,
                _ => a == b,
            })
        }
        0x5b => {
            if buf.get(*cur) != Some(&0x12) {
                return Err(AmlError::UnsupportedOpcode);
            }
            *cur += 1;
            let mut p = Parser::new(buf);
            p.pos = *cur;
            let name = crate::read_name_string(&mut p, "\\")?;
            if name != "\\_OSI" || p.read_u8()? != 0 {
                return Err(AmlError::UnsupportedOpcode);
            }
            *cur = p.pos;
            Ok(true)
        }
        b if crate::is_parse_name_lead(b) => {
            let mut p = Parser::new(buf);
            p.pos = *cur - 1;
            let name = crate::read_name_string(&mut p, "\\")?;
            if name != "\\_OSI" {
                return Err(AmlError::UnsupportedOpcode);
            }
            let after = p.pos + 1;
            let arg = crate::try_read_simple_value(&mut p, after)?;
            let crate::NameValue::String(arg) = arg else {
                return Err(AmlError::TypeMismatch);
            };
            *cur = p.pos;
            match crate::eval::evaluate_method("\\_OSI", &[Value::String(arg)])? {
                Value::Integer(v) => Ok(v != 0),
                _ => Err(AmlError::TypeMismatch),
            }
        }
        _ => Err(AmlError::UnsupportedOpcode),
    }
}

pub(crate) fn osi_constant(node: &crate::AmlNode) -> Result<Option<u64>, AmlError> {
    if node.kind != NodeKind::Name {
        return Ok(None);
    }
    let Some(crate::NameValue::Integer(initial)) = node.value.as_ref() else {
        return Ok(None);
    };
    if NAMESPACE
        .lock()
        .resolved_osi_names
        .iter()
        .any(|p| p.as_str() == node.path)
    {
        return Ok(None);
    }
    let work: Vec<_> = NAMESPACE
        .lock()
        .load_assignments
        .iter()
        .filter(|a| a.target.as_str() == node.path && !a.guards.is_empty())
        .cloned()
        .collect();
    let mut value = *initial;
    let mut changed = false;
    for assignment in work {
        let body = bytes(&assignment.source)?;
        // Address/Field reads, target expressions and arbitrary calls are
        // deliberately excluded from this OS-interface data path.
        if !matches!(body.first(), Some(0 | 1 | 0xff | 0x0a..=0x0c | 0x0e)) {
            continue;
        }
        let mut active = true;
        for guard in &assignment.guards {
            let buf = bytes(&guard.bytes)?;
            let mut cur = 0;
            let decision = match osi_condition(&buf, &mut cur, 0) {
                Ok(value) if cur == buf.len() => value,
                _ => {
                    active = false;
                    break;
                }
            };
            if decision == guard.inverted {
                active = false;
                break;
            }
        }
        if active {
            let mut p = Parser::new(&body);
            let crate::NameValue::Integer(v) = crate::try_read_simple_value(&mut p, 1)? else {
                return Err(AmlError::TypeMismatch);
            };
            if p.pos != body.len() {
                return Err(AmlError::OutOfPkg);
            }
            value = v;
            changed = true;
        }
    }
    NAMESPACE
        .lock()
        .resolved_osi_names
        .push(narf_lib::tcb_arena::TcbString::copy_from_str(&node.path));
    if changed {
        crate::update_name_value(&node.path, crate::NameValue::Integer(value));
        Ok(Some(value))
    } else {
        Ok(None)
    }
}
