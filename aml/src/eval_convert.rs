//! Owned AML data conversions; mutable interpreter objects stay in eval_object.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/exconvrt.c::{acpi_ex_convert_to_integer,
//! acpi_ex_convert_to_buffer,acpi_ex_convert_to_string} and
//! exmisc.c::acpi_ex_do_logical_op are conversion/comparison design references.
//! These Rust helpers retain the compatibility limitations documented below;
//! this provenance does not claim complete ACPICA conversion support.

use crate::shared::{shared_bytes, shared_vec, SharedString, SharedVec};
use crate::{AmlError, Value};

/// ACPI 6.5 §19.6.86 LEqual semantics: Integer/Integer compare
/// numerically; String/String and Buffer/Buffer compare element-wise.
/// Mixed types fall back to integer coercion (matches the prior
/// behaviour for the integer-vs-integer common case).
pub(super) fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Buffer(x), Value::Buffer(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Package(x), Value::Package(y)) => x == y,
        _ => a.as_integer() == b.as_integer(),
    }
}

/// ACPI 6.5 §19.6.143 ToBuffer. Integer → 8-byte little-endian
/// buffer; String → UTF-8 bytes + trailing NUL; Buffer → identity.
pub(super) fn to_buffer(v: &Value) -> Value {
    match v {
        Value::Integer(n) => Value::Buffer(shared_bytes(&n.to_le_bytes())),
        Value::String(s) => {
            let mut b = shared_bytes(s.as_bytes());
            b.push(0);
            Value::Buffer(b)
        }
        Value::Buffer(b) => Value::Buffer(b.clone()),
        Value::Package(_) => Value::Buffer(shared_vec()),
    }
}

/// ACPI 6.5 §19.6.146 ToInteger. Integer → identity; Buffer → first
/// 8 bytes as u64 little-endian; String → parsed decimal or
/// `0x`-prefix hex (case-insensitive).
pub(super) fn to_integer(v: &Value) -> Value {
    match v {
        Value::Integer(_) => v.clone(),
        Value::Buffer(_) => Value::Integer(v.as_integer()),
        Value::String(s) => {
            let s = s.trim();
            let n = if let Some(stripped) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(stripped, 16).unwrap_or(0)
            } else {
                s.parse::<u64>().unwrap_or(0)
            };
            Value::Integer(n)
        }
        Value::Package(_) => Value::Integer(0),
    }
}

/// ACPI 6.5 §19.6.147 ToString(Buffer, Length). Stops at the first
/// NUL byte or `len` bytes, whichever comes first. `len = u64::MAX`
/// (the spec sentinel "ones") means "until NUL or end".
pub(super) fn to_string(v: &Value, len: u64) -> Value {
    let bytes: SharedVec<u8> = match v {
        Value::Buffer(b) => b.clone(),
        Value::String(s) => shared_bytes(s.as_bytes()),
        Value::Integer(n) => shared_bytes(&n.to_le_bytes()),
        Value::Package(_) => shared_vec(),
    };
    let cap = if len == u64::MAX || len > bytes.len() as u64 {
        bytes.len()
    } else {
        len as usize
    };
    let mut out = SharedString::new();
    for &b in bytes.iter().take(cap) {
        if b == 0 {
            break;
        }
        out.push(b as char);
    }
    Value::String(out)
}

/// ACPI 6.5 §19.6.144 ToDecimalString. Integer → decimal text;
/// Buffer → comma-joined per-byte decimals; String → identity.
pub(super) fn to_decimal_string(v: &Value) -> Value {
    use core::fmt::Write as _;
    match v {
        Value::Integer(n) => {
            let mut s = SharedString::new();
            let _ = write!(&mut s, "{}", n);
            Value::String(s)
        }
        Value::String(s) => Value::String(s.clone()),
        Value::Buffer(b) => {
            let mut s = SharedString::new();
            for (i, byte) in b.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                let _ = write!(&mut s, "{}", byte);
            }
            Value::String(s)
        }
        Value::Package(_) => Value::String(SharedString::new()),
    }
}

/// ACPI 6.5 §19.6.145 ToHexString. Same shape as ToDecimalString
/// but `0xNN` (uppercase) per byte.
pub(super) fn to_hex_string(v: &Value) -> Value {
    use core::fmt::Write as _;
    match v {
        Value::Integer(n) => {
            let mut s = SharedString::new();
            let _ = write!(&mut s, "{:X}", n);
            Value::String(s)
        }
        Value::String(s) => Value::String(s.clone()),
        Value::Buffer(b) => {
            let mut s = SharedString::new();
            for (i, byte) in b.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                let _ = write!(&mut s, "0x{:02X}", byte);
            }
            Value::String(s)
        }
        Value::Package(_) => Value::String(SharedString::new()),
    }
}

/// ACPI 6.5 §19.6.21 Concatenate. Type of result follows type of
/// `a`: two integers → 16-byte buffer; two strings → joined string;
/// two buffers → joined buffer. Mixed types coerce `b` to `a`'s type.
pub(super) fn concatenate_resources(a: Value, b: Value) -> Result<Value, AmlError> {
    fn payload(bytes: &[u8]) -> Result<usize, AmlError> {
        let mut offset = 0;
        while offset < bytes.len() {
            let tag = bytes[offset];
            let header = if tag & 0x80 != 0 { 3 } else { 1 };
            let len = if header == 3 {
                let pair = bytes
                    .get(offset + 1..offset + 3)
                    .ok_or(AmlError::Truncated)?;
                usize::from(u16::from_le_bytes([pair[0], pair[1]]))
            } else {
                usize::from(tag & 7)
            };
            let end = offset
                .checked_add(header + len)
                .filter(|end| *end <= bytes.len())
                .ok_or(AmlError::Truncated)?;
            if tag == 0x79 {
                if end != bytes.len()
                    || (bytes[offset + 1] != 0
                        && bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0)
                {
                    return Err(AmlError::OperandValue);
                }
                return Ok(offset);
            }
            offset = end;
        }
        Err(AmlError::Truncated)
    }
    let (Value::Buffer(mut a), Value::Buffer(b)) = (a, b) else {
        return Err(AmlError::TypeMismatch);
    };
    let end_a = payload(&a)?;
    let end_b = payload(&b)?;
    a.truncate(end_a);
    a.extend_from_slice(&b[..end_b]);
    a.extend_from_slice(&[0x79, 0]);
    Ok(Value::Buffer(a))
}

pub(super) fn concatenate(a: &Value, b: &Value) -> Value {
    match a {
        Value::Integer(x) => {
            // Integer + anything → buffer of `x` then `b` coerced
            // to buffer.
            let mut out = shared_bytes(&x.to_le_bytes());
            if let Value::Buffer(b2) = to_buffer(b) {
                out.extend_from_slice(&b2);
            }
            Value::Buffer(out)
        }
        Value::String(s) => {
            let mut out = s.clone();
            match b {
                Value::String(t) => out.push_str(t),
                Value::Integer(n) => {
                    use core::fmt::Write as _;
                    let _ = write!(&mut out, "{}", n);
                }
                Value::Buffer(_) => {
                    if let Value::String(t) = to_string(b, u64::MAX) {
                        out.push_str(&t);
                    }
                }
                Value::Package(_) => {}
            }
            Value::String(out)
        }
        Value::Buffer(x) => {
            let mut out = x.clone();
            if let Value::Buffer(b2) = to_buffer(b) {
                out.extend_from_slice(&b2);
            }
            Value::Buffer(out)
        }
        Value::Package(_) => a.clone(),
    }
}

/// Match opcode predicate (ACPI 6.5 §19.6.85). `op` is one of
/// MTR(0)/MEQ(1)/MLE(2)/MLT(3)/MGE(4)/MGT(5).
pub(super) fn match_check(elem: &Value, op: u8, target: &Value) -> bool {
    use core::cmp::Ordering as O;
    match op {
        0 => true, // MTR — match everything
        1 => values_equal(elem, target),
        2 => matches!(values_cmp(elem, target), O::Less | O::Equal),
        3 => matches!(values_cmp(elem, target), O::Less),
        4 => matches!(values_cmp(elem, target), O::Greater | O::Equal),
        5 => matches!(values_cmp(elem, target), O::Greater),
        _ => false,
    }
}

/// Ordering comparison for `LGreater` / `LLess`. ACPI 6.5 §19.6.87 and
/// §19.6.88 say these operate on Integer, String, and Buffer types — the
/// same coverage as `LEqual`. Buffer and String compare lexicographically.
/// Mixed types fall back to integer coercion (matches the integer-only
/// pre-fix behaviour for the common case). Package ordering isn't defined
/// by ACPI; we coerce to integer so the result is at least deterministic.
pub(super) fn values_cmp(a: &Value, b: &Value) -> core::cmp::Ordering {
    match (a, b) {
        (Value::Buffer(x), Value::Buffer(y)) => x.cmp(y),
        (Value::String(x), Value::String(y)) => x.cmp(y),
        _ => a.as_integer().cmp(&b.as_integer()),
    }
}
