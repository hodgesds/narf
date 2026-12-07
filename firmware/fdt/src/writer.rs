// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FDT writer helpers: append `/chosen` properties to a DTB in place.
//!
//! The UEFI loader uses these to hand the EFI handoff to the kernel
//! (Linux `/chosen` property names): the EFI system-table address
//! and the final EFI memory map after `ExitBootServices`. The
//! buffer is the DTB plus slack the caller reserved past
//! `totalsize`; every function checks capacity before touching the
//! blob and returns `Err` on overflow, leaving the blob unmodified.
//!
//! The struct block grows by the property token, which shifts the
//! strings block forward; the header (`off_dt_strings`,
//! `size_dt_struct`, `size_dt_strings`, `totalsize`) is updated
//! to match. A property name already present in the strings block
//! is reused; otherwise it is appended to the strings block.

use crate::{parse_header, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_NOP, FDT_PROP};

/// A writer failure. The blob is left unmodified.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WriterError {
    /// Not a valid FDT (bad header or out-of-bounds layout).
    InvalidBlob,
    /// No `/chosen` node exists in the struct block.
    NoChosenNode,
    /// Not enough slack past `totalsize` for the new property.
    OutOfSpace,
}

/// Append a `u64` property to `/chosen`, or replace its value when
/// the name already exists with an 8-byte payload.
///
/// Returns the new `totalsize`.
pub fn insert_chosen_u64_prop(buf: &mut [u8], name: &str, value: u64) -> Result<u32, WriterError> {
    insert_chosen_prop(buf, name, &value.to_be_bytes())
}

/// Append a `u32` property to `/chosen`, or replace its value when
/// the name already exists with a 4-byte payload.
///
/// Returns the new `totalsize`.
pub fn insert_chosen_u32_prop(buf: &mut [u8], name: &str, value: u32) -> Result<u32, WriterError> {
    insert_chosen_prop(buf, name, &value.to_be_bytes())
}

fn be_u32_at(buf: &[u8], off: usize) -> Option<u32> {
    if off + 4 > buf.len() {
        return None;
    }
    Some(u32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn put_be_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_be_bytes());
}

/// Find `name` (NUL-terminated) in the strings block; `None` when
/// absent.
fn strings_find(strings: &[u8], name: &str) -> Option<usize> {
    let target = name.as_bytes();
    let mut i = 0;
    while i + target.len() < strings.len() {
        if &strings[i..i + target.len()] == target && strings[i + target.len()] == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn insert_chosen_prop(buf: &mut [u8], name: &str, value: &[u8]) -> Result<u32, WriterError> {
    let hdr = parse_header(buf).ok_or(WriterError::InvalidBlob)?;
    let struct_start = hdr.off_dt_struct as usize;
    let struct_end = struct_start + hdr.size_dt_struct as usize;
    let strings_start = hdr.off_dt_strings as usize;
    let strings_end = strings_start + hdr.size_dt_strings as usize;
    let totalsize = hdr.totalsize as usize;
    if struct_end > totalsize || strings_end > totalsize || totalsize > buf.len() {
        return Err(WriterError::InvalidBlob);
    }
    let strings = &buf[strings_start..strings_end];

    // Walk the struct block to the `/chosen` node: the root opens
    // first, then its depth-1 children. Record the byte offset
    // where the chosen node's property list ends (its END_NODE, or
    // a nested BEGIN_NODE), and whether `name` already exists there.
    let mut cur = struct_start;
    // Root BEGIN_NODE + name (padded to 4).
    let token = be_u32_at(buf, cur).ok_or(WriterError::InvalidBlob)?;
    if token != FDT_BEGIN_NODE {
        return Err(WriterError::InvalidBlob);
    }
    cur += 4;
    while cur < struct_end && buf[cur] != 0 {
        cur += 1;
    }
    cur = (cur + 4) & !3;
    if cur > struct_end {
        return Err(WriterError::InvalidBlob);
    }

    let mut chosen_start = None;
    while cur + 4 <= struct_end {
        let token = be_u32_at(buf, cur).ok_or(WriterError::InvalidBlob)?;
        match token {
            FDT_BEGIN_NODE => {
                // Node name: NUL-terminated, 4-byte padded.
                let name_start = cur + 4;
                let mut name_end = name_start;
                while name_end < struct_end && buf[name_end] != 0 {
                    name_end += 1;
                }
                if name_end >= struct_end {
                    return Err(WriterError::InvalidBlob);
                }
                let node_name = core::str::from_utf8(&buf[name_start..name_end])
                    .map_err(|_| WriterError::InvalidBlob)?;
                let after = (name_end + 4) & !3;
                if node_name == "chosen" {
                    chosen_start = Some(after);
                    break;
                }
                // Not the chosen node: skip its whole subtree.
                let mut depth = 1;
                cur = after;
                while cur + 4 <= struct_end && depth > 0 {
                    let t = be_u32_at(buf, cur).ok_or(WriterError::InvalidBlob)?;
                    match t {
                        FDT_BEGIN_NODE => {
                            depth += 1;
                            cur += 4;
                            while cur < struct_end && buf[cur] != 0 {
                                cur += 1;
                            }
                            cur = (cur + 4) & !3;
                        }
                        FDT_END_NODE => {
                            depth -= 1;
                            cur += 4;
                        }
                        FDT_PROP => {
                            let len =
                                be_u32_at(buf, cur + 4).ok_or(WriterError::InvalidBlob)? as usize;
                            cur += 12 + ((len + 3) & !3);
                        }
                        FDT_NOP => cur += 4,
                        _ => return Err(WriterError::InvalidBlob),
                    }
                }
                if depth != 0 {
                    return Err(WriterError::InvalidBlob);
                }
            }
            FDT_END_NODE => {
                // The root's own END_NODE: no /chosen node.
                return Err(WriterError::NoChosenNode);
            }
            FDT_PROP => {
                // A root property: skip it.
                let len = be_u32_at(buf, cur + 4).ok_or(WriterError::InvalidBlob)? as usize;
                cur += 12 + ((len + 3) & !3);
            }
            FDT_NOP => cur += 4,
            _ => return Err(WriterError::InvalidBlob),
        }
    }
    let props_start = chosen_start.ok_or(WriterError::NoChosenNode)?;

    // Scan the chosen node's properties: find the insertion point
    // (first END_NODE or nested BEGIN_NODE) and an existing
    // property of the same name.
    let mut cur = props_start;
    let mut insert_at = None;
    let mut existing: Option<(usize, usize)> = None;
    while cur + 4 <= struct_end {
        let token = be_u32_at(buf, cur).ok_or(WriterError::InvalidBlob)?;
        match token {
            FDT_PROP => {
                let len = be_u32_at(buf, cur + 4).ok_or(WriterError::InvalidBlob)? as usize;
                let nameoff = be_u32_at(buf, cur + 8).ok_or(WriterError::InvalidBlob)? as usize;
                let payload_start = cur + 12;
                let payload_end = payload_start + len;
                if payload_end > struct_end {
                    return Err(WriterError::InvalidBlob);
                }
                // Compare against the strings block.
                if nameoff + name.len() < strings.len()
                    && &strings[nameoff..nameoff + name.len()] == name.as_bytes()
                    && strings[nameoff + name.len()] == 0
                {
                    existing = Some((payload_start, len));
                }
                cur = payload_end + ((4 - len % 4) % 4);
            }
            FDT_BEGIN_NODE | FDT_END_NODE | FDT_END => {
                insert_at = Some(cur);
                break;
            }
            FDT_NOP => cur += 4,
            _ => return Err(WriterError::InvalidBlob),
        }
    }
    let insert_at = insert_at.ok_or(WriterError::InvalidBlob)?;

    // Same-name, same-length property: overwrite in place.
    if let Some((payload_start, len)) = existing {
        if len == value.len() {
            buf[payload_start..payload_start + len].copy_from_slice(value);
            return Ok(hdr.totalsize);
        }
        // Different length: fall through and append a duplicate;
        // the reader takes the last match, so the new value wins.
    }

    let prop_size = 12 + ((value.len() + 3) & !3);
    let name_known = strings_find(strings, name).is_some();
    let name_extra = if name_known { 0 } else { name.len() + 1 };
    if totalsize + prop_size + name_extra > buf.len() {
        return Err(WriterError::OutOfSpace);
    }
    let nameoff = if name_known {
        strings_find(strings, name).unwrap_or(0) as u32
    } else {
        hdr.size_dt_strings
    };

    // Shift everything from the insertion point forward by the
    // property token size: the struct-block tail after the new
    // property (the chosen node's END_NODE, the root END_NODE,
    // FDT_END) and the strings block. Shifting only the strings
    // block would leave the new token overwriting the terminators,
    // so the struct block would end in zeros and the next insert
    // would fail InvalidBlob on the zero token.
    buf.copy_within(insert_at..totalsize, insert_at + prop_size);
    // Write the property token at the insertion point.
    put_be_u32(buf, insert_at, FDT_PROP);
    put_be_u32(buf, insert_at + 4, value.len() as u32);
    put_be_u32(buf, insert_at + 8, nameoff);
    buf[insert_at + 12..insert_at + 12 + value.len()].copy_from_slice(value);
    for b in &mut buf[insert_at + 12 + value.len()..insert_at + prop_size] {
        *b = 0;
    }
    // Append the name to the (shifted) strings block when new.
    if !name_known {
        let new_strings_start = strings_start + prop_size;
        let name_at = new_strings_start + hdr.size_dt_strings as usize;
        buf[name_at..name_at + name.len()].copy_from_slice(name.as_bytes());
        buf[name_at + name.len()] = 0;
    }
    // Update the header.
    put_be_u32(buf, 4, (totalsize + prop_size + name_extra) as u32);
    put_be_u32(buf, 12, hdr.off_dt_strings + prop_size as u32);
    put_be_u32(buf, 32, hdr.size_dt_strings + name_extra as u32);
    put_be_u32(buf, 36, hdr.size_dt_struct + prop_size as u32);
    Ok((totalsize + prop_size + name_extra) as u32)
}
