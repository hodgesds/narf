// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NARF coreutil: narf-bootctl
//!
//! Manage UEFI boot options (`Boot####` / `BootOrder` / `BootNext`)
//! from within NARF, through the efivarfs file ABI — the same
//! interface Linux `efibootmgr` uses (`/sys/firmware/efi/efivars`):
//! each variable is a file `VariableName-<guid>`, reads prepend the
//! four-byte little-endian attribute word, and writes replace the
//! complete value.
//!
//! Writes are enabled by default, like Linux — there is no opt-in
//! flag and the tool never refuses for lack of one (decision D1,
//! reversed 2026-12-06).
//!
//! ```text
//! narf-bootctl [--efivars DIR] list
//! narf-bootctl [--efivars DIR] add --file PATH --part-uuid GUID
//!     --part-num N --part-start LBA --part-size BLOCKS
//!     [--description DESC] [--no-next]
//! narf-bootctl [--efivars DIR] promote --bootnum XXXX
//! ```
//!
//! `add` creates a `Boot####` entry for the EFI binary at `PATH` on
//! the GPT partition (`--part-uuid` / `--part-num` / `--part-start` /
//! `--part-size` describe it — the #3102 orchestrator discovers
//! these; this tool takes them as arguments), appends the number to
//! `BootOrder`, and sets `BootNext` for a one-shot test boot unless
//! `--no-next` is given. An existing entry with the same device path
//! is reused instead of creating a duplicate. `promote` moves an
//! entry to the front of `BootOrder` — the mark-good step a new NARF
//! runs after a successful one-shot boot; a failed boot simply never
//! promotes.
//!
//! Wire layout reference: the canonical `EFI_LOAD_OPTION` encoder
//! and device-path builder live in `efi/src/variable.rs` — this
//! tool re-implements the same layout with fixed-size stack buffers
//! because userspace binaries have no heap (narf-libc has no global
//! allocator). The host fixture tests in `efi/src/tests.rs` cover
//! the wire bytes; keep the two in agreement.
//!
//! Reference: UEFI 2.10 §3.1.2 (`EFI_LOAD_OPTION`), §10 (device
//! paths), §8.2 (variable attributes).

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use narf_libc as libc;

/// Default efivarfs mount — the Linux path.
const EFIVARS_DEFAULT: &[u8] = b"/sys/firmware/efi/efivars";

/// `EFI_GLOBAL_VARIABLE` GUID (`{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}`),
/// the namespace for `BootOrder` / `Boot####` / `BootNext`.
const GLOBAL_GUID_STR: &[u8] = b"8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Attributes for a `Boot####` / `BootOrder` / `BootNext` variable:
/// `NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS`.
const BOOT_ATTRS: u32 = 0x7;

/// `EFI_LOAD_OPTION` Attributes: the option is active.
const LOAD_OPTION_ACTIVE: u32 = 0x0000_0001;

/// Largest boot number (`BootFFFF`).
const MAX_BOOT_NUM: u16 = 0xFFFF;

/// Most `Boot####` entries a scan collects (far above any real firmware).
const MAX_ENTRIES: usize = 256;

/// Largest `Boot####` value this tool writes: attributes + length +
/// description (≤ 64 chars) + device path (HD 42 + FilePath ≤ 264 +
/// end 4). 2048 leaves ample headroom.
const VALUE_BUF: usize = 2048;
/// Largest `BootOrder` value: attributes + 256 numbers.
const ORDER_BUF: usize = 516;
/// Joined `<efivars>/<filename>` path buffer.
const PATH_BUF: usize = 512;
/// `Boot####-<guid>` filename buffer (45 bytes + NUL).
const NAME_BUF: usize = 64;
/// Description / file-path text buffers.
const DESC_BUF: usize = 128;
const FILE_BUF: usize = 256;

/// A GPT partition the firmware boots from.
#[derive(Copy, Clone, Debug)]
struct Part {
    number: u32,
    start_lba: u64,
    size_blocks: u64,
    guid: [u8; 16],
}

/// Write `bytes` to `fd`, looping on short writes. Returns false on
/// any write error.
unsafe fn write_all(fd: i32, bytes: &[u8]) -> bool {
    let mut written = 0usize;
    while written < bytes.len() {
        // SAFETY: bytes is a valid slice; posix_write is a syscall shim.
        let n = unsafe {
            libc::posix_write(
                fd,
                bytes.as_ptr().add(written) as *const _,
                bytes.len() - written,
            )
        };
        if n <= 0 {
            return false;
        }
        written += n as usize;
    }
    true
}

/// Write `bytes` to fd 1 (stdout), looping on short writes.
unsafe fn write_stdout(bytes: &[u8]) {
    // SAFETY: stdout is fd 1.
    unsafe {
        let _ = write_all(1, bytes);
    }
}

/// Write `bytes` to fd 2 (stderr), looping on short writes.
unsafe fn write_stderr(bytes: &[u8]) {
    // SAFETY: stderr is fd 2.
    unsafe {
        let _ = write_all(2, bytes);
    }
}

/// Print `bytes` + `\n` to stdout.
unsafe fn out_line(bytes: &[u8]) {
    // SAFETY: stdout is fd 1.
    unsafe {
        write_stdout(bytes);
        write_stdout(b"\n");
    }
}

/// Print `narf-bootctl: <msg>\n` to stderr.
unsafe fn err_line(msg: &[u8]) {
    // SAFETY: stderr is fd 2.
    unsafe {
        write_stderr(b"narf-bootctl: ");
        write_stderr(msg);
        write_stderr(b"\n");
    }
}

/// Walk a NUL-terminated C string and return its byte length.
unsafe fn cstr_len(p: *const u8) -> usize {
    let mut n = 0usize;
    // SAFETY: caller guarantees p is NUL-terminated.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

/// Argument `i` as bytes (without its NUL terminator). The caller
/// chooses `'a`: the argv strings outlive `main`, so any lifetime
/// the caller needs is sound.
unsafe fn arg_bytes<'a>(argv: *const *const u8, i: i32) -> &'a [u8] {
    // SAFETY: i < argc, so argv[i] is a valid pointer to a
    // NUL-terminated C string passed by the kernel exec machinery.
    let arg_ptr = unsafe { *argv.offset(i as isize) };
    if arg_ptr.is_null() {
        return b"";
    }
    // SAFETY: arg_ptr points at a NUL-terminated string.
    let len = unsafe { cstr_len(arg_ptr) };
    // SAFETY: arg_ptr points at len valid bytes.
    unsafe { core::slice::from_raw_parts(arg_ptr, len) }
}

/// Print the usage text to `write` (stdout for `--help`, stderr for
/// errors).
unsafe fn usage_impl(write: unsafe fn(&[u8])) {
    // SAFETY: the caller passes a valid fd writer.
    unsafe {
        write(b"Usage: narf-bootctl [--efivars DIR] <command> [options]\n");
        write(b"Manage UEFI boot options (Boot####/BootOrder/BootNext) through efivarfs.\n");
        write(b"Commands:\n");
        write(b"  list\n");
        write(b"      List Boot#### entries: number, active flag, description, file path.\n");
        write(b"  add --file PATH --part-uuid GUID --part-num N --part-start LBA --part-size BLOCKS [--description DESC] [--no-next]\n");
        write(b"      Create a Boot#### entry for the EFI binary at PATH on the GPT\n");
        write(b"      partition, append it to BootOrder, and set BootNext (one-shot)\n");
        write(b"      unless --no-next. Reuses an existing entry with the same path.\n");
        write(b"  promote --bootnum XXXX\n");
        write(b"      Move BootXXXX to the front of BootOrder (mark-good after a\n");
        write(b"      successful one-shot boot).\n");
    }
}

/// Print the usage text to stderr.
unsafe fn usage() {
    // SAFETY: stderr is fd 2.
    unsafe {
        usage_impl(write_stderr);
    }
}

/// Print the usage text to stdout.
unsafe fn usage_out() {
    // SAFETY: stdout is fd 1.
    unsafe {
        usage_impl(write_stdout);
    }
}

// ── Small parsers / formatters (no heap) ─────────────────────────

/// Parse a decimal or `0x`-prefixed hex integer. Empty input and
/// overflow fail.
fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let (digits, radix) = if s.len() > 2 && s[0] == b'0' && (s[1] == b'x' || s[1] == b'X') {
        (&s[2..], 16u64)
    } else {
        (s, 10u64)
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' if radix == 16 => (b - b'a' + 10) as u64,
            b'A'..=b'F' if radix == 16 => (b - b'A' + 10) as u64,
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        v = v.checked_mul(radix)?.checked_add(d)?;
    }
    Some(v)
}

/// One hex digit's value, or `None`.
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parse a GUID in canonical `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`
/// form into its 16 wire bytes (data1/data2/data3 little-endian,
/// data4 bytewise — the GPT / EFI on-disk order).
fn parse_guid(s: &[u8]) -> Option<[u8; 16]> {
    if s.len() != 36 {
        return None;
    }
    for &i in &[8usize, 13, 18, 23] {
        if s[i] != b'-' {
            return None;
        }
    }
    let mut hex = [0u8; 32];
    let mut j = 0;
    for &b in s.iter() {
        if b == b'-' {
            continue;
        }
        hex[j] = b;
        j += 1;
    }
    let mut nibbles = [0u8; 32];
    for i in 0..32 {
        nibbles[i] = hex_val(hex[i])?;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
    }
    // data1/data2/data3 are little-endian on the wire; the text form
    // is big-endian, so reverse those three fields.
    out[0..4].reverse();
    out[4..6].reverse();
    out[6..8].reverse();
    Some(out)
}

/// Write one byte as two lowercase hex digits at `out[pos..pos+2]`.
fn put_hex(out: &mut [u8; 36], pos: usize, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out[pos] = HEX[(byte >> 4) as usize];
    out[pos + 1] = HEX[(byte & 0x0f) as usize];
}

/// Format a GUID's 16 wire bytes as canonical lowercase text into
/// `out` (36 bytes). Mirrors `parse_guid`.
fn format_guid(g: &[u8; 16], out: &mut [u8; 36]) {
    // data1/data2/data3 print big-endian (reverse of wire order).
    put_hex(out, 0, g[3]);
    put_hex(out, 2, g[2]);
    put_hex(out, 4, g[1]);
    put_hex(out, 6, g[0]);
    out[8] = b'-';
    put_hex(out, 9, g[5]);
    put_hex(out, 11, g[4]);
    out[13] = b'-';
    put_hex(out, 14, g[7]);
    put_hex(out, 16, g[6]);
    out[18] = b'-';
    put_hex(out, 19, g[8]);
    put_hex(out, 21, g[9]);
    out[23] = b'-';
    for i in 0..6 {
        put_hex(out, 24 + i * 2, g[10 + i]);
    }
}

/// Format `v` as 4 uppercase hex digits into `out`.
fn hex4(v: u16, out: &mut [u8; 4]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out[0] = HEX[((v >> 12) & 0xf) as usize];
    out[1] = HEX[((v >> 8) & 0xf) as usize];
    out[2] = HEX[((v >> 4) & 0xf) as usize];
    out[3] = HEX[(v & 0xf) as usize];
}

/// The efivarfs filename for a boot number: `Boot%04X-<guid>`
/// (45 bytes). Writes a NUL terminator after it and returns the
/// length without the NUL.
fn boot_filename(num: u16, out: &mut [u8; NAME_BUF]) -> usize {
    out[0..4].copy_from_slice(b"Boot");
    let mut h = [0u8; 4];
    hex4(num, &mut h);
    out[4..8].copy_from_slice(&h);
    out[8] = b'-';
    let mut g = [0u8; 36];
    let guid = [
        0x61, 0xDF, 0xB4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B,
        0x8C,
    ];
    format_guid(&guid, &mut g);
    out[9..45].copy_from_slice(&g);
    out[45] = 0;
    45
}

/// Join `dir` + `/` + `name` into `out` (NUL-terminated), returning
/// the length without the NUL, or `None` if it does not fit.
fn join_path(dir: &[u8], name: &[u8], out: &mut [u8; PATH_BUF]) -> Option<usize> {
    if dir.len() + 1 + name.len() + 1 > PATH_BUF {
        return None;
    }
    let mut off = 0;
    out[off..off + dir.len()].copy_from_slice(dir);
    off += dir.len();
    if off == 0 || out[off - 1] != b'/' {
        out[off] = b'/';
        off += 1;
    }
    out[off..off + name.len()].copy_from_slice(name);
    off += name.len();
    out[off] = 0;
    Some(off)
}

// ── Wire encoding (mirrors efi/src/variable.rs) ──────────────────

/// Build the FilePathList for a boot option into `out`: HD node for
/// `part`, FilePath node for `file` (a `\EFI\...` path — a leading
/// backslash is added when missing), end node. Returns the bytes
/// written, or `None` if the buffer is too small.
fn build_device_path(part: &Part, file: &[u8], out: &mut [u8]) -> Option<usize> {
    // FilePath node text: leading backslash + path, one u16 per byte
    // (bytes >= 0x80 become '?' — argv paths are ASCII in practice).
    let mut units = 1usize; // leading backslash
    for &b in file {
        let _ = b;
        units += 1;
    }
    units += 1; // NUL terminator
    let node_len = 4 + units * 2;
    let total = 42 + node_len + 4;
    if out.len() < total || node_len > u16::MAX as usize {
        return None;
    }
    // HD node (UEFI 2.10 §10.3.5), 42 bytes. PartitionFormat: GPT,
    // SignatureType: GUID.
    out[0] = 0x04;
    out[1] = 0x01;
    out[2..4].copy_from_slice(&42u16.to_le_bytes());
    out[4..8].copy_from_slice(&part.number.to_le_bytes());
    out[8..16].copy_from_slice(&part.start_lba.to_le_bytes());
    out[16..24].copy_from_slice(&part.size_blocks.to_le_bytes());
    out[24..40].copy_from_slice(&part.guid);
    out[40] = 0x02;
    out[41] = 0x02;
    // FilePath node (UEFI 2.10 §10.3.7).
    let mut off = 42;
    out[off] = 0x04;
    out[off + 1] = 0x04;
    out[off + 2..off + 4].copy_from_slice(&(node_len as u16).to_le_bytes());
    off += 4;
    let mut put_unit = |off: &mut usize, byte: u8| {
        let cp: u16 = if byte < 0x80 { byte as u16 } else { 0x3F };
        out[*off..*off + 2].copy_from_slice(&cp.to_le_bytes());
        *off += 2;
    };
    put_unit(&mut off, b'\\');
    for (idx, &b) in file.iter().enumerate() {
        if idx == 0 && b == b'\\' {
            // Leading backslash already emitted above.
            continue;
        }
        put_unit(&mut off, b);
    }
    put_unit(&mut off, 0);
    // End Entire Device Path node.
    out[off] = 0x7f;
    out[off + 1] = 0xff;
    out[off + 2..off + 4].copy_from_slice(&4u16.to_le_bytes());
    off += 4;
    Some(off)
}

/// Encode an `EFI_LOAD_OPTION` into `out`: attributes + length +
/// NUL-terminated UCS-2 description + FilePathList. Returns the
/// bytes written, or `None` if the buffer is too small.
fn encode_load_option(
    attrs: u32,
    desc: &[u8],
    device_path: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = 6 + (desc.len() + 1) * 2 + device_path.len();
    if out.len() < total || device_path.len() > u16::MAX as usize {
        return None;
    }
    out[0..4].copy_from_slice(&attrs.to_le_bytes());
    out[4..6].copy_from_slice(&(device_path.len() as u16).to_le_bytes());
    let mut off = 6;
    for &b in desc {
        let cp: u16 = if b < 0x80 { b as u16 } else { 0x3F };
        out[off..off + 2].copy_from_slice(&cp.to_le_bytes());
        off += 2;
    }
    out[off..off + 2].copy_from_slice(&[0, 0]);
    off += 2;
    out[off..off + device_path.len()].copy_from_slice(device_path);
    off += device_path.len();
    Some(off)
}

/// Parse an `EFI_LOAD_OPTION` value (without its attribute word):
/// returns `(attributes, file_path_list)` on success. The
/// description is skipped, not decoded, by this helper.
fn parse_load_option(data: &[u8]) -> Option<(u32, &[u8])> {
    if data.len() < 8 {
        return None;
    }
    let attrs = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let path_len = usize::from(u16::from_le_bytes([data[4], data[5]]));
    let term = data[6..].chunks_exact(2).position(|u| u == [0, 0])?;
    let path_start = 6 + (term + 1) * 2;
    let path_end = path_start.checked_add(path_len)?;
    if path_end > data.len() {
        return None;
    }
    Some((attrs, &data[path_start..path_end]))
}

/// Decode the description of an `EFI_LOAD_OPTION` value into `out`
/// as bytes (UCS-2 units < 0x80 as-is, others '?'), NUL-terminated.
/// Returns the byte count without the NUL, or `None` if it does not
/// fit or the option does not parse.
fn load_option_description(data: &[u8], out: &mut [u8]) -> Option<usize> {
    if data.len() < 8 {
        return None;
    }
    let term = data[6..].chunks_exact(2).position(|u| u == [0, 0])?;
    if term + 1 > out.len() {
        return None;
    }
    for i in 0..term {
        let unit = u16::from_le_bytes([data[6 + i * 2], data[6 + i * 2 + 1]]);
        out[i] = if unit < 0x80 { unit as u8 } else { b'?' };
    }
    out[term] = 0;
    Some(term)
}

/// Extract the FilePath text from a device path into `out` as bytes
/// (UCS-2 units < 0x80 as-is, others '?'), NUL-terminated. Returns
/// the byte count without the NUL, or `None` if there is no FilePath
/// node or it does not fit.
fn device_path_file(device_path: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut off = 0usize;
    while off + 4 <= device_path.len() {
        let node = &device_path[off..];
        let len = usize::from(u16::from_le_bytes([node[2], node[3]]));
        if len < 4 || off + len > device_path.len() {
            return None;
        }
        if node[0] == 0x04 && node[1] == 0x04 {
            // FilePath node: CHAR16 text after the 4-byte header.
            let text = &node[4..len];
            let units = text.len() / 2;
            let mut n = 0usize;
            for i in 0..units {
                let unit = u16::from_le_bytes([text[i * 2], text[i * 2 + 1]]);
                if unit == 0 {
                    break;
                }
                if n + 1 >= out.len() {
                    return None;
                }
                out[n] = if unit < 0x80 { unit as u8 } else { b'?' };
                n += 1;
            }
            out[n] = 0;
            return Some(n);
        }
        if (node[0] == 0x7f || node[0] == 0xff) && node[1] == 0xff {
            return None;
        }
        off += len;
    }
    None
}

// ── efivarfs file access ──────────────────────────────────────────

/// Read a whole variable file (attribute word + data) into `buf`.
/// Returns the bytes read, or `None` on open/read failure.
unsafe fn read_variable(dir: &[u8], name: &[u8], buf: &mut [u8]) -> Option<usize> {
    let mut path = [0u8; PATH_BUF];
    let _ = join_path(dir, name, &mut path)?;
    // SAFETY: path is NUL-terminated by join_path.
    let fd = unsafe { libc::posix_open(path.as_ptr() as *const i8, libc::O_RDONLY, 0) };
    if fd < 0 {
        return None;
    }
    let mut n = 0usize;
    while n < buf.len() {
        // SAFETY: fd is open; buf is a valid writable slice.
        let r = unsafe { libc::posix_read(fd, buf.as_mut_ptr().add(n) as *mut _, buf.len() - n) };
        if r < 0 {
            // SAFETY: fd is open.
            unsafe {
                libc::posix_close(fd);
            }
            return None;
        }
        if r == 0 {
            break;
        }
        n += r as usize;
    }
    // SAFETY: fd is open.
    unsafe {
        libc::posix_close(fd);
    }
    Some(n)
}

/// Write a whole variable file: the 4-byte attribute word + `data`.
/// Creates the file when it does not exist. Returns false on any
/// failure (including a read-only efivarfs mount).
unsafe fn write_variable(dir: &[u8], name: &[u8], attrs: u32, data: &[u8]) -> bool {
    let mut payload = [0u8; VALUE_BUF + 4];
    if data.len() + 4 > VALUE_BUF {
        return false;
    }
    payload[0..4].copy_from_slice(&attrs.to_le_bytes());
    payload[4..4 + data.len()].copy_from_slice(data);
    let total = 4 + data.len();
    let mut path = [0u8; PATH_BUF];
    let Some(_) = join_path(dir, name, &mut path) else {
        return false;
    };
    // SAFETY: path is NUL-terminated by join_path.
    let fd = unsafe {
        libc::posix_open(
            path.as_ptr() as *const i8,
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
            0o644,
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: fd is open; payload is a valid slice.
    let ok = unsafe { write_all(fd, &payload[..total]) };
    // SAFETY: fd is open.
    unsafe {
        libc::posix_close(fd);
    }
    ok
}

/// Scan the efivarfs directory: collect the `Boot####` numbers
/// present (in the global-variable namespace) and whether a
/// `BootOrder` file exists. Returns `None` when the directory
/// cannot be opened.
unsafe fn scan_efivars(
    dir: &[u8],
    numbers: &mut [u16; MAX_ENTRIES],
    has_boot_order: &mut bool,
) -> Option<usize> {
    let mut path = [0u8; PATH_BUF];
    if dir.len() + 1 > PATH_BUF {
        return None;
    }
    path[..dir.len()].copy_from_slice(dir);
    path[dir.len()] = 0;
    // SAFETY: path is NUL-terminated.
    let d = unsafe { libc::opendir(path.as_ptr() as *const i8) };
    if d.is_null() {
        return None;
    }
    let mut count = 0usize;
    loop {
        // SAFETY: d was returned by opendir.
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            break;
        }
        // dirent.d_name is a C string at a known offset.
        // SAFETY: ent is valid, d_name is a [c_char; 256] field.
        let name_ptr = unsafe { core::ptr::addr_of!((*ent).d_name) as *const u8 };
        // SAFETY: name_ptr points at a NUL-terminated string.
        let nlen = unsafe { cstr_len(name_ptr) };
        // SAFETY: name_ptr points at nlen valid bytes.
        let name = unsafe { core::slice::from_raw_parts(name_ptr, nlen) };
        if name.len() == 45
            && name[..4] == *b"Boot"
            && name[8] == b'-'
            && name[9..] == *GLOBAL_GUID_STR
        {
            if let Some(num) = parse_boot_hex(&name[4..8]) {
                if count < MAX_ENTRIES {
                    numbers[count] = num;
                    count += 1;
                }
            }
        } else if name.len() == 46
            && name[..9] == *b"BootOrder"
            && name[9] == b'-'
            && name[10..] == *GLOBAL_GUID_STR
        {
            *has_boot_order = true;
        }
    }
    // SAFETY: d was returned by opendir.
    unsafe {
        libc::closedir(d);
    }
    // Sort ascending (insertion sort — at most 256 entries).
    for i in 1..count {
        let mut j = i;
        while j > 0 && numbers[j] < numbers[j - 1] {
            numbers.swap(j, j - 1);
            j -= 1;
        }
    }
    Some(count)
}

/// Parse 4 hex digits (uppercase or lowercase) as a boot number.
fn parse_boot_hex(s: &[u8]) -> Option<u16> {
    if s.len() != 4 {
        return None;
    }
    let mut v: u16 = 0;
    for &b in s {
        let d = hex_val(b)? as u16;
        v = v.checked_mul(16)?.checked_add(d)?;
    }
    Some(v)
}

/// Read `BootOrder` (attribute word stripped) into `order`.
/// `has_order` says whether the file exists; a missing file means
/// an empty order. Returns `None` on read failure.
unsafe fn read_boot_order(
    dir: &[u8],
    has_order: bool,
    order: &mut [u16; MAX_ENTRIES],
) -> Option<usize> {
    if !has_order {
        return Some(0);
    }
    let mut name = [0u8; NAME_BUF];
    name[..9].copy_from_slice(b"BootOrder");
    name[9] = b'-';
    name[10..46].copy_from_slice(GLOBAL_GUID_STR);
    name[46] = 0;
    let mut buf = [0u8; ORDER_BUF];
    // SAFETY: dir/name are valid; buf is a writable slice.
    let n = unsafe { read_variable(dir, &name[..46], &mut buf) }?;
    if n < 4 || (n - 4) % 2 != 0 {
        return None;
    }
    let count = (n - 4) / 2;
    if count > MAX_ENTRIES {
        return None;
    }
    for i in 0..count {
        order[i] = u16::from_le_bytes([buf[4 + i * 2], buf[4 + i * 2 + 1]]);
    }
    Some(count)
}

/// Write `BootOrder` from `order[..count]`.
unsafe fn write_boot_order(dir: &[u8], order: &[u16], count: usize) -> bool {
    let mut data = [0u8; ORDER_BUF];
    for i in 0..count {
        data[i * 2..i * 2 + 2].copy_from_slice(&order[i].to_le_bytes());
    }
    let mut name = [0u8; NAME_BUF];
    name[..9].copy_from_slice(b"BootOrder");
    name[9] = b'-';
    name[10..46].copy_from_slice(GLOBAL_GUID_STR);
    name[46] = 0;
    // SAFETY: dir/name are valid; data is a valid slice.
    unsafe { write_variable(dir, &name[..46], BOOT_ATTRS, &data[..count * 2]) }
}

// ── Commands ──────────────────────────────────────────────────────

/// `list`: print each `Boot####` entry.
unsafe fn cmd_list(dir: &[u8]) -> i32 {
    let mut numbers = [0u16; MAX_ENTRIES];
    let mut has_order = false;
    // SAFETY: dir is a valid byte slice.
    let Some(count) = (unsafe { scan_efivars(dir, &mut numbers, &mut has_order) }) else {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"cannot open the efivarfs directory (is it mounted?)");
        }
        return 1;
    };
    let mut value = [0u8; VALUE_BUF];
    let mut desc = [0u8; DESC_BUF];
    let mut file = [0u8; FILE_BUF];
    for &num in numbers.iter().take(count) {
        let mut fname = [0u8; NAME_BUF];
        let flen = boot_filename(num, &mut fname);
        // SAFETY: dir/fname are valid; value is a writable slice.
        let n = unsafe { read_variable(dir, &fname[..flen], &mut value) };
        let mut line = [0u8; 512];
        let mut off = 0usize;
        line[off..off + 4].copy_from_slice(b"Boot");
        off += 4;
        let mut h = [0u8; 4];
        hex4(num, &mut h);
        line[off..off + 4].copy_from_slice(&h);
        off += 4;
        let parsed = n.and_then(|len| {
            parse_load_option(&value[4..len]).map(|(attrs, path)| (attrs, path, len))
        });
        match parsed {
            Some((attrs, path, len)) => {
                line[off] = if attrs & 1 != 0 { b'A' } else { b' ' };
                off += 1;
                line[off] = b' ';
                off += 1;
                let dlen = load_option_description(&value[4..len], &mut desc).unwrap_or(0);
                let flen2 = device_path_file(path, &mut file).unwrap_or(0);
                line[off..off + dlen].copy_from_slice(&desc[..dlen]);
                off += dlen;
                line[off..off + 2].copy_from_slice(b"  ");
                off += 2;
                line[off..off + flen2].copy_from_slice(&file[..flen2]);
                off += flen2;
            }
            None => {
                line[off..off + 3].copy_from_slice(b"  ?");
                off += 3;
            }
        }
        // SAFETY: stdout is fd 1.
        unsafe {
            out_line(&line[..off]);
        }
    }
    let _ = has_order;
    0
}

/// Parsed `add` arguments.
struct AddArgs<'a> {
    file: &'a [u8],
    desc: &'a [u8],
    part: Part,
    no_next: bool,
}

/// `add`: create (or reuse) a `Boot####` entry, append it to
/// `BootOrder`, and set `BootNext` unless `--no-next`.
unsafe fn cmd_add(dir: &[u8], args: &AddArgs) -> i32 {
    // Build the device path, then the load option.
    let mut dp = [0u8; VALUE_BUF];
    let Some(dp_len) = build_device_path(&args.part, args.file, &mut dp) else {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"file path too long");
        }
        return 1;
    };
    let mut value = [0u8; VALUE_BUF];
    let Some(value_len) =
        encode_load_option(LOAD_OPTION_ACTIVE, args.desc, &dp[..dp_len], &mut value)
    else {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"description or path too long");
        }
        return 1;
    };
    // Scan for an existing entry with the same device path, and for
    // the free numbers.
    let mut numbers = [0u16; MAX_ENTRIES];
    let mut has_order = false;
    // SAFETY: dir is a valid byte slice.
    let Some(count) = (unsafe { scan_efivars(dir, &mut numbers, &mut has_order) }) else {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"cannot open the efivarfs directory (is it mounted?)");
        }
        return 1;
    };
    let mut existing: Option<u16> = None;
    let mut probe = [0u8; VALUE_BUF];
    for &num in numbers.iter().take(count) {
        let mut fname = [0u8; NAME_BUF];
        let flen = boot_filename(num, &mut fname);
        // SAFETY: dir/fname are valid; probe is a writable slice.
        if let Some(n) = unsafe { read_variable(dir, &fname[..flen], &mut probe) } {
            if let Some((_, path)) = parse_load_option(&probe[4..n]) {
                if path == &dp[..dp_len] {
                    existing = Some(num);
                    break;
                }
            }
        }
    }
    let num = match existing {
        Some(n) => n,
        None => {
            // First free number.
            let mut free: Option<u16> = None;
            let mut cand: u32 = 0;
            while cand <= MAX_BOOT_NUM as u32 {
                let c = cand as u16;
                if !numbers[..count].contains(&c) {
                    free = Some(c);
                    break;
                }
                cand += 1;
            }
            let Some(n) = free else {
                // SAFETY: stderr is fd 2.
                unsafe {
                    err_line(b"no free Boot#### number");
                }
                return 1;
            };
            n
        }
    };
    // Write the Boot#### variable (create or replace).
    let mut fname = [0u8; NAME_BUF];
    let flen = boot_filename(num, &mut fname);
    // SAFETY: dir/fname are valid; value is a valid slice.
    if !(unsafe { write_variable(dir, &fname[..flen], BOOT_ATTRS, &value[..value_len]) }) {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"cannot write the Boot#### variable (is efivarfs mounted read-write?)");
        }
        return 1;
    }
    // Append to BootOrder when absent.
    let mut order = [0u16; MAX_ENTRIES];
    // SAFETY: dir is valid; order is a writable array.
    let Some(mut olen) = (unsafe { read_boot_order(dir, has_order, &mut order) }) else {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"cannot read BootOrder");
        }
        return 1;
    };
    if !order[..olen].contains(&num) {
        if olen >= MAX_ENTRIES {
            // SAFETY: stderr is fd 2.
            unsafe {
                err_line(b"BootOrder is full");
            }
            return 1;
        }
        order[olen] = num;
        olen += 1;
        // SAFETY: dir is valid.
        if !(unsafe { write_boot_order(dir, &order, olen) }) {
            // SAFETY: stderr is fd 2.
            unsafe {
                err_line(b"cannot write BootOrder");
            }
            return 1;
        }
    }
    // Set BootNext for the one-shot test boot, unless asked not to.
    if !args.no_next {
        let mut next_name = [0u8; NAME_BUF];
        next_name[..8].copy_from_slice(b"BootNext");
        next_name[8] = b'-';
        next_name[9..45].copy_from_slice(GLOBAL_GUID_STR);
        next_name[45] = 0;
        // SAFETY: dir/name are valid.
        if !(unsafe { write_variable(dir, &next_name[..45], BOOT_ATTRS, &num.to_le_bytes()) }) {
            // SAFETY: stderr is fd 2.
            unsafe {
                err_line(b"cannot write BootNext");
            }
            return 1;
        }
    }
    // Report what happened.
    let mut msg = [0u8; 128];
    let mut off = 0usize;
    let verb: &[u8] = if existing.is_some() {
        b"reused "
    } else {
        b"created "
    };
    msg[off..off + verb.len()].copy_from_slice(verb);
    off += verb.len();
    msg[off..off + 4].copy_from_slice(b"Boot");
    off += 4;
    let mut h = [0u8; 4];
    hex4(num, &mut h);
    msg[off..off + 4].copy_from_slice(&h);
    off += 4;
    if !args.no_next {
        msg[off..off + 19].copy_from_slice(b", BootNext one-shot");
        off += 19;
    }
    // SAFETY: stdout is fd 1.
    unsafe {
        out_line(&msg[..off]);
    }
    0
}

/// `promote`: move `num` to the front of `BootOrder`.
unsafe fn cmd_promote(dir: &[u8], num: u16) -> i32 {
    let mut numbers = [0u16; MAX_ENTRIES];
    let mut has_order = false;
    // SAFETY: dir is a valid byte slice.
    let Some(_) = (unsafe { scan_efivars(dir, &mut numbers, &mut has_order) }) else {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"cannot open the efivarfs directory (is it mounted?)");
        }
        return 1;
    };
    let mut order = [0u16; MAX_ENTRIES];
    // SAFETY: dir is valid; order is a writable array.
    let Some(olen) = (unsafe { read_boot_order(dir, has_order, &mut order) }) else {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"cannot read BootOrder");
        }
        return 1;
    };
    // Remove the number wherever it sits, then prepend it.
    let mut kept = [0u16; MAX_ENTRIES];
    let mut klen = 0usize;
    for &n in order.iter().take(olen) {
        if n != num {
            kept[klen] = n;
            klen += 1;
        }
    }
    if klen >= MAX_ENTRIES {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"BootOrder is full");
        }
        return 1;
    }
    for i in (0..klen).rev() {
        kept[i + 1] = kept[i];
    }
    kept[0] = num;
    // SAFETY: dir is valid.
    if !(unsafe { write_boot_order(dir, &kept, klen + 1) }) {
        // SAFETY: stderr is fd 2.
        unsafe {
            err_line(b"cannot write BootOrder");
        }
        return 1;
    }
    let mut msg = [0u8; 64];
    let mut off = 0usize;
    msg[off..off + 4].copy_from_slice(b"Boot");
    off += 4;
    let mut h = [0u8; 4];
    hex4(num, &mut h);
    msg[off..off + 4].copy_from_slice(&h);
    off += 4;
    msg[off..off + 25].copy_from_slice(b" promoted to BootOrder[0]");
    off += 25;
    // SAFETY: stdout is fd 1.
    unsafe {
        out_line(&msg[..off]);
    }
    0
}

#[no_mangle]
// argv is the kernel-exec-provided argument vector; the entry signature is fixed.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn main(argc: i32, argv: *const *const u8, _envp: *const *const u8) -> i32 {
    // Global option: --efivars DIR (default: the Linux path).
    let mut efivars: &[u8] = EFIVARS_DEFAULT;
    let mut i = 1i32;
    // SAFETY: argv[i] is a valid C string for i < argc.
    while i < argc && unsafe { arg_bytes(argv, i) } == b"--efivars" {
        if i + 1 >= argc {
            // SAFETY: stderr is fd 2.
            unsafe {
                err_line(b"--efivars needs a directory");
                usage();
            }
            return 2;
        }
        // SAFETY: argv[i + 1] is a valid C string.
        efivars = unsafe { arg_bytes(argv, i + 1) };
        i += 2;
    }
    if i >= argc {
        // SAFETY: stderr is fd 2.
        unsafe {
            usage();
        }
        return 2;
    }
    // SAFETY: argv[i] is a valid C string.
    let cmd = unsafe { arg_bytes(argv, i) };
    i += 1;
    if cmd == b"--help" || cmd == b"-h" || cmd == b"help" {
        // SAFETY: stdout is fd 1.
        unsafe {
            usage_out();
        }
        return 0;
    }
    if cmd == b"list" {
        if i != argc {
            // SAFETY: stderr is fd 2.
            unsafe {
                err_line(b"list takes no options");
                usage();
            }
            return 2;
        }
        // SAFETY: efivars is a valid byte slice.
        return unsafe { cmd_list(efivars) };
    }
    if cmd == b"add" {
        let mut file: Option<&[u8]> = None;
        let mut desc: &[u8] = b"NARF";
        let mut part_uuid: Option<[u8; 16]> = None;
        let mut part_num: Option<u32> = None;
        let mut part_start: Option<u64> = None;
        let mut part_size: Option<u64> = None;
        let mut no_next = false;
        while i < argc {
            // SAFETY: argv[i] is a valid C string.
            let a = unsafe { arg_bytes(argv, i) };
            let (key, inline_val): (&[u8], Option<&[u8]>) = match a.iter().position(|&b| b == b'=')
            {
                Some(eq) if a.starts_with(b"--") => (&a[..eq], Some(&a[eq + 1..])),
                _ => (a, None),
            };
            let take_value = |i: &mut i32| -> Option<&[u8]> {
                match inline_val {
                    Some(v) => Some(v),
                    None => {
                        if *i + 1 >= argc {
                            return None;
                        }
                        *i += 1;
                        // SAFETY: argv[*i] is a valid C string.
                        Some(unsafe { arg_bytes(argv, *i) })
                    }
                }
            };
            if key == b"--file" {
                let Some(v) = take_value(&mut i) else {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--file needs a path");
                    }
                    return 2;
                };
                file = Some(v);
            } else if key == b"--description" {
                let Some(v) = take_value(&mut i) else {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--description needs text");
                    }
                    return 2;
                };
                desc = v;
            } else if key == b"--part-uuid" {
                let Some(v) = take_value(&mut i) else {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--part-uuid needs a GUID");
                    }
                    return 2;
                };
                part_uuid = parse_guid(v);
                if part_uuid.is_none() {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(
                            b"--part-uuid is not a GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)",
                        );
                    }
                    return 2;
                }
            } else if key == b"--part-num" {
                let Some(v) = take_value(&mut i) else {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--part-num needs a number");
                    }
                    return 2;
                };
                part_num = parse_u64(v).and_then(|n| u32::try_from(n).ok());
                if part_num.is_none() {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--part-num is not a number");
                    }
                    return 2;
                }
            } else if key == b"--part-start" {
                let Some(v) = take_value(&mut i) else {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--part-start needs a number");
                    }
                    return 2;
                };
                part_start = parse_u64(v);
                if part_start.is_none() {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--part-start is not a number");
                    }
                    return 2;
                }
            } else if key == b"--part-size" {
                let Some(v) = take_value(&mut i) else {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--part-size needs a number");
                    }
                    return 2;
                };
                part_size = parse_u64(v);
                if part_size.is_none() {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--part-size is not a number");
                    }
                    return 2;
                }
            } else if key == b"--no-next" {
                no_next = true;
            } else {
                // SAFETY: stderr is fd 2.
                unsafe {
                    err_line(b"unknown add option");
                    usage();
                }
                return 2;
            }
            i += 1;
        }
        let (Some(file), Some(uuid), Some(num), Some(start), Some(size)) =
            (file, part_uuid, part_num, part_start, part_size)
        else {
            // SAFETY: stderr is fd 2.
            unsafe {
                err_line(
                    b"add needs --file, --part-uuid, --part-num, --part-start and --part-size",
                );
                usage();
            }
            return 2;
        };
        if file.len() > 128 || desc.len() > 64 {
            // SAFETY: stderr is fd 2.
            unsafe {
                err_line(b"--file is limited to 128 bytes and --description to 64");
            }
            return 2;
        }
        let args = AddArgs {
            file,
            desc,
            part: Part {
                number: num,
                start_lba: start,
                size_blocks: size,
                guid: uuid,
            },
            no_next,
        };
        // SAFETY: efivars is a valid byte slice.
        return unsafe { cmd_add(efivars, &args) };
    }
    if cmd == b"promote" {
        let mut bootnum: Option<u16> = None;
        while i < argc {
            // SAFETY: argv[i] is a valid C string.
            let a = unsafe { arg_bytes(argv, i) };
            let (key, inline_val): (&[u8], Option<&[u8]>) = match a.iter().position(|&b| b == b'=')
            {
                Some(eq) if a.starts_with(b"--") => (&a[..eq], Some(&a[eq + 1..])),
                _ => (a, None),
            };
            if key == b"--bootnum" {
                let v = match inline_val {
                    Some(v) => v,
                    None => {
                        if i + 1 >= argc {
                            // SAFETY: stderr is fd 2.
                            unsafe {
                                err_line(b"--bootnum needs a number");
                            }
                            return 2;
                        }
                        i += 1;
                        // SAFETY: argv[i] is a valid C string.
                        unsafe { arg_bytes(argv, i) }
                    }
                };
                let digits = if v.starts_with(b"Boot") || v.starts_with(b"boot") {
                    &v[4..]
                } else {
                    v
                };
                bootnum = parse_boot_hex(digits);
                if bootnum.is_none() {
                    // SAFETY: stderr is fd 2.
                    unsafe {
                        err_line(b"--bootnum needs 4 hex digits (e.g. 0001)");
                    }
                    return 2;
                }
            } else {
                // SAFETY: stderr is fd 2.
                unsafe {
                    err_line(b"unknown promote option");
                    usage();
                }
                return 2;
            }
            i += 1;
        }
        let Some(num) = bootnum else {
            // SAFETY: stderr is fd 2.
            unsafe {
                err_line(b"promote needs --bootnum XXXX");
                usage();
            }
            return 2;
        };
        // SAFETY: efivars is a valid byte slice.
        return unsafe { cmd_promote(efivars, num) };
    }
    // SAFETY: stderr is fd 2.
    unsafe {
        err_line(b"unknown command");
        usage();
    }
    2
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
