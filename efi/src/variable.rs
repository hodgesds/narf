// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UEFI variable storage codecs — UEFI 2.10 §8.2 + §32.
//!
//! Variable Attributes, well-known GUIDs (Global, Image Security
//! Database), name UCS-2 encoding, and the EFI_SIGNATURE_LIST walker
//! the kernel needs to inspect Secure Boot's `db` / `dbx`.

extern crate alloc;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Variable Attributes bitfield (UEFI 2.10 §8.2.1).
pub mod attr {
    pub const NON_VOLATILE: u32 = 1 << 0;
    pub const BOOTSERVICE_ACCESS: u32 = 1 << 1;
    pub const RUNTIME_ACCESS: u32 = 1 << 2;
    pub const HARDWARE_ERROR_RECORD: u32 = 1 << 3;
    /// Deprecated in 2.x but still seen on older firmwares.
    pub const AUTHENTICATED_WRITE_ACCESS: u32 = 1 << 4;
    pub const TIME_BASED_AUTHENTICATED_WRITE_ACCESS: u32 = 1 << 5;
    pub const APPEND_WRITE: u32 = 1 << 6;
    pub const ENHANCED_AUTHENTICATED_ACCESS: u32 = 1 << 7;
}

/// EFI GUID — 16 bytes. Same layout as Microsoft's GUID: a 32-bit
/// `data1`, two 16-bit halves, and an 8-byte tail. Wire is mixed-
/// endian: data1/data2/data3 are little-endian; data4 is bytewise.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    pub const fn new(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        let mut b = [0u8; 16];
        let d1b = d1.to_le_bytes();
        b[0] = d1b[0];
        b[1] = d1b[1];
        b[2] = d1b[2];
        b[3] = d1b[3];
        let d2b = d2.to_le_bytes();
        b[4] = d2b[0];
        b[5] = d2b[1];
        let d3b = d3.to_le_bytes();
        b[6] = d3b[0];
        b[7] = d3b[1];
        b[8] = d4[0];
        b[9] = d4[1];
        b[10] = d4[2];
        b[11] = d4[3];
        b[12] = d4[4];
        b[13] = d4[5];
        b[14] = d4[6];
        b[15] = d4[7];
        Self(b)
    }
}

/// `EFI_GLOBAL_VARIABLE` GUID (`{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}`)
/// — the namespace for `BootOrder`, `Boot####`, `Lang`, `Timeout`,
/// `SecureBoot`, `SetupMode`, `PK`, `KEK`, `SignatureSupport`.
pub const EFI_GLOBAL_VARIABLE: Guid = Guid::new(
    0x8BE4_DF61,
    0x93CA,
    0x11D2,
    [0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C],
);

/// `EFI_IMAGE_SECURITY_DATABASE_GUID`
/// (`{D719B2CB-3D3A-4596-A3BC-DAD00E67656F}`) — namespace for `db`
/// + `dbx` Secure Boot signature databases.
pub const EFI_IMAGE_SECURITY_DATABASE_GUID: Guid = Guid::new(
    0xD719_B2CB,
    0x3D3A,
    0x4596,
    [0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F],
);

/// `EFI_CERT_X509_GUID` — denotes one entry in `db`/`dbx` is an
/// X.509 certificate.
pub const EFI_CERT_X509_GUID: Guid = Guid::new(
    0xA559_3F58,
    0x094D,
    0x4D33,
    [0xAA, 0xC4, 0x39, 0xCC, 0x88, 0x2D, 0x65, 0xF7],
);

/// `EFI_CERT_SHA256_GUID` — entry is a 32-byte SHA-256 hash.
pub const EFI_CERT_SHA256_GUID: Guid = Guid::new(
    0xC1C4_1626,
    0x504C,
    0x4092,
    [0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28],
);

/// Encode a Rust `&str` into the UCS-2 little-endian form UEFI
/// variable names use, NUL-terminated. Supplementary-plane characters
/// produce a single replacement `?` codepoint to keep the codec total.
pub fn encode_name(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2 + 2);
    for c in s.chars() {
        let cp = if c as u32 <= 0xFFFF {
            c as u16
        } else {
            b'?' as u16
        };
        out.extend_from_slice(&cp.to_le_bytes());
    }
    // NUL terminator.
    out.extend_from_slice(&[0, 0]);
    out
}

/// Encode a Rust string as the NUL-terminated `CHAR16` array consumed by
/// EFI Runtime Services. UEFI variable names use UCS-2 rather than UTF-16,
/// so supplementary-plane characters are replaced with `?`.
pub fn encode_name_ucs2(s: &str) -> Vec<u16> {
    let mut out = Vec::with_capacity(s.chars().count() + 1);
    out.extend(
        s.chars()
            .map(|c| u16::try_from(c as u32).unwrap_or(u16::from(b'?'))),
    );
    out.push(0);
    out
}

/// Decode a UCS-2 LE NUL-terminated name to UTF-8. Invalid UCS-2 code
/// points are replaced with U+FFFD.
pub fn decode_name(buf: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i + 2 <= buf.len() {
        let cp = u16::from_le_bytes([buf[i], buf[i + 1]]);
        if cp == 0 {
            break;
        }
        out.push(char::from_u32(u32::from(cp)).unwrap_or('\u{fffd}'));
        i += 2;
    }
    out
}

/// Decode a NUL-terminated EFI `CHAR16` variable name to UTF-8.
pub fn decode_name_ucs2(buf: &[u16]) -> String {
    let mut out = String::new();
    for &cp in buf {
        if cp == 0 {
            break;
        }
        out.push(char::from_u32(u32::from(cp)).unwrap_or('\u{fffd}'));
    }
    out
}

// ── EFI_SIGNATURE_LIST walker (UEFI 2.10 §32.4.1) ────────────────

/// One Signature List header — 28 bytes:
///
/// ```text
///   0..16:  SignatureType (GUID)
///   16..20: SignatureListSize (u32) — total list bytes
///   20..24: SignatureHeaderSize (u32) — vendor header length
///   24..28: SignatureSize (u32) — per-entry length (incl. owner GUID)
/// ```
///
/// Followed by `SignatureHeaderSize` bytes of vendor header, then
/// `(SignatureListSize - 28 - SignatureHeaderSize) /
/// SignatureSize` signature entries. Each entry begins with a
/// 16-byte SignatureOwner GUID then `SignatureSize - 16` bytes of
/// data (X.509 cert, SHA-256 hash, etc.).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SignatureListHeader {
    pub signature_type: Guid,
    pub list_size: u32,
    pub header_size: u32,
    pub entry_size: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SignatureListError {
    Short,
    /// `entry_size <= 16` — every entry must hold a SignatureOwner
    /// GUID plus at least one byte of data.
    BadEntrySize,
    /// `list_size` smaller than the header itself.
    InvalidListSize,
}

impl SignatureListHeader {
    pub fn decode(buf: &[u8]) -> Result<Self, SignatureListError> {
        if buf.len() < 28 {
            return Err(SignatureListError::Short);
        }
        let mut g = [0u8; 16];
        g.copy_from_slice(&buf[..16]);
        let h = Self {
            signature_type: Guid(g),
            list_size: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            header_size: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            entry_size: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
        };
        if h.list_size < 28 + h.header_size {
            return Err(SignatureListError::InvalidListSize);
        }
        if h.entry_size <= 16 {
            return Err(SignatureListError::BadEntrySize);
        }
        Ok(h)
    }

    /// Number of entries this list claims to hold.
    pub fn entry_count(&self) -> u32 {
        let body = self.list_size - 28 - self.header_size;
        if self.entry_size == 0 {
            0
        } else {
            body / self.entry_size
        }
    }
}

/// Decoded signature-database entry — a SignatureOwner GUID + the
/// raw signature bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureEntry<'a> {
    pub owner: Guid,
    pub data: &'a [u8],
}

/// Iterate a single EFI_SIGNATURE_LIST. Returns the decoded header
/// and an iterator of entries. Caller can chain successive lists by
/// advancing the input by `header.list_size`.
pub fn parse_signature_list<'a>(
    buf: &'a [u8],
) -> Result<(SignatureListHeader, Vec<SignatureEntry<'a>>), SignatureListError> {
    let h = SignatureListHeader::decode(buf)?;
    let total = h.list_size as usize;
    if buf.len() < total {
        return Err(SignatureListError::Short);
    }
    let entries_start = 28 + h.header_size as usize;
    let mut entries = Vec::with_capacity(h.entry_count() as usize);
    let mut off = entries_start;
    let entry_size = h.entry_size as usize;
    while off + entry_size <= total {
        let mut owner = [0u8; 16];
        owner.copy_from_slice(&buf[off..off + 16]);
        let data = &buf[off + 16..off + entry_size];
        entries.push(SignatureEntry {
            owner: Guid(owner),
            data,
        });
        off += entry_size;
    }
    Ok((h, entries))
}

// ── UEFI boot options (UEFI 2.10 §3.1.2 + §10) ─────────────────

/// `EFI_LOAD_OPTION` Attributes: the option is active — the
/// firmware may boot it (UEFI 2.10 §3.1.2).
pub const LOAD_OPTION_ACTIVE: u32 = 0x0000_0001;

/// Attributes for a `Boot####` variable: non-volatile, visible to
/// boot services and at runtime (UEFI 2.10 §8.2.1).
pub const BOOT_OPTION_ATTRIBUTES: u32 =
    attr::NON_VOLATILE | attr::BOOTSERVICE_ACCESS | attr::RUNTIME_ACCESS;

/// Device-path node type / subtype codes (UEFI 2.10 §10.2).
pub mod device_path {
    /// Media Device Path type.
    pub const MEDIA: u8 = 0x04;
    /// Media / Hard Drive subtype.
    pub const HD: u8 = 0x01;
    /// Media / File Path subtype.
    pub const FILE_PATH: u8 = 0x04;
    /// End-of-Device-Path type.
    pub const END: u8 = 0x7f;
    /// End Entire Device Path subtype.
    pub const END_ENTIRE: u8 = 0xff;
    /// HD node length in bytes (UEFI 2.10 §10.3.5).
    pub const HD_NODE_LEN: u16 = 42;
    /// HD PartitionFormat: GPT.
    pub const HD_FORMAT_GPT: u8 = 0x02;
    /// HD SignatureType: 128-bit GUID.
    pub const HD_SIGNATURE_GUID: u8 = 0x02;
}

/// A GPT partition the firmware boots from, as the HD device-path
/// node (UEFI 2.10 §10.3.5) identifies it: partition number, start
/// LBA, size in blocks, and the partition's unique GUID (the GPT
/// on-disk byte order — the same mixed-endian layout `Guid` holds).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HdPartition {
    pub number: u32,
    pub start_lba: u64,
    pub size_blocks: u64,
    pub guid: Guid,
}

/// Errors decoding an `EFI_LOAD_OPTION` or building one into a
/// caller-supplied buffer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LoadOptionError {
    /// Fewer than 8 bytes — no attributes + FilePathListLength.
    Short,
    /// `FilePathListLength` runs past the end of the buffer.
    BadFilePathListLength,
    /// The description has no NUL terminator.
    DescriptionNotTerminated,
    /// The FilePathList is not a well-formed device path (no end node).
    BadDevicePath,
    /// A length does not fit its field (odd-length `BootOrder`,
    /// FilePathList over 64 KiB).
    InvalidLength,
    /// Caller buffer too small for `encode_into` / the builder.
    TooSmall,
}

/// A decoded `EFI_LOAD_OPTION` (UEFI 2.10 §3.1.2):
///
/// ```text
///   0..4:   Attributes (u32)
///   4..6:   FilePathListLength (u16) — FilePathList bytes
///   6..:    Description (NUL-terminated CHAR16)
///   ..:     FilePathList (device path)
///   ..:     OptionalData (trailing bytes, if any)
/// ```
///
/// The description must not contain NUL — the wire format ends it
/// at the first NUL, so an embedded NUL would truncate it on
/// decode. (An argv string cannot contain NUL, so the NARF-side
/// tool cannot produce one.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadOption {
    pub attributes: u32,
    pub description: String,
    pub file_path_list: Vec<u8>,
    pub optional_data: Vec<u8>,
}

impl LoadOption {
    /// Wire length of `encode()`: attributes + length + NUL-terminated
    /// UCS-2 description + FilePathList + optional data.
    pub fn encoded_len(&self) -> usize {
        6 + (self.description.chars().count() + 1) * 2
            + self.file_path_list.len()
            + self.optional_data.len()
    }

    /// Encode to a fresh `Vec` — see [`LoadOption::encode_into`].
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.encoded_len()];
        // Length was computed from the same fields; cannot fail.
        let _ = self.encode_into(&mut out);
        out
    }

    /// Encode into `out`, returning the bytes written. The caller
    /// buffer must hold at least `encoded_len()` bytes. No-alloc, so
    /// a userspace tool can reuse this layout without a heap.
    pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, LoadOptionError> {
        let len = self.encoded_len();
        if out.len() < len {
            return Err(LoadOptionError::TooSmall);
        }
        if self.file_path_list.len() > u16::MAX as usize {
            return Err(LoadOptionError::InvalidLength);
        }
        out[0..4].copy_from_slice(&self.attributes.to_le_bytes());
        out[4..6].copy_from_slice(&(self.file_path_list.len() as u16).to_le_bytes());
        let mut off = 6;
        for c in self.description.chars() {
            let cp = if (c as u32) <= 0xFFFF {
                c as u16
            } else {
                b'?' as u16
            };
            out[off..off + 2].copy_from_slice(&cp.to_le_bytes());
            off += 2;
        }
        out[off..off + 2].copy_from_slice(&[0, 0]);
        off += 2;
        out[off..off + self.file_path_list.len()].copy_from_slice(&self.file_path_list);
        off += self.file_path_list.len();
        out[off..off + self.optional_data.len()].copy_from_slice(&self.optional_data);
        off += self.optional_data.len();
        debug_assert_eq!(off, len);
        Ok(off)
    }

    /// Decode an `EFI_LOAD_OPTION`. The FilePathList must validate as
    /// a device path (an end node terminates it); trailing bytes after
    /// the FilePathList become `optional_data`.
    pub fn decode(data: &[u8]) -> Result<Self, LoadOptionError> {
        if data.len() < 8 {
            return Err(LoadOptionError::Short);
        }
        let attributes = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let path_len = usize::from(u16::from_le_bytes([data[4], data[5]]));
        let Some(term) = data[6..].chunks_exact(2).position(|u| u == [0, 0]) else {
            return Err(LoadOptionError::DescriptionNotTerminated);
        };
        let mut units = Vec::with_capacity(term);
        for chunk in data[6..6 + term * 2].chunks_exact(2) {
            units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        let description = decode_name_ucs2(&units);
        let path_start = 6 + (term + 1) * 2;
        let Some(path_end) = path_start.checked_add(path_len) else {
            return Err(LoadOptionError::BadFilePathListLength);
        };
        if path_end > data.len() {
            return Err(LoadOptionError::BadFilePathListLength);
        }
        let file_path_list = data[path_start..path_end].to_vec();
        if !validate_device_path(&file_path_list) {
            return Err(LoadOptionError::BadDevicePath);
        }
        Ok(Self {
            attributes,
            description,
            file_path_list,
            optional_data: data[path_end..].to_vec(),
        })
    }
}

/// Whether `data` is a well-formed device path: nodes of at least 4
/// bytes, each in bounds, terminated by an end node (type `0x7f` or
/// `0xff`, subtype `0xff`). Mirrors the efivarfs-side validator
/// (`filesystem/src/efivarfs.rs::validate_device_path`) — the two
/// must agree, or a load option this crate builds would be rejected
/// on write.
pub fn validate_device_path(data: &[u8]) -> bool {
    let mut offset = 0usize;
    while offset.checked_add(4).is_some_and(|end| end <= data.len()) {
        let node = &data[offset..];
        let len = usize::from(u16::from_le_bytes([node[2], node[3]]));
        if len < 4 || offset.checked_add(len).is_none_or(|end| end > data.len()) {
            return false;
        }
        if matches!(node[0], 0x7f | 0xff) && node[1] == 0xff {
            return true;
        }
        offset += len;
    }
    false
}

/// Length of the FilePathList `build_device_path` produces for
/// `file_path`: HD node (42) + FilePath node + end node (4).
pub fn device_path_len(file_path: &str) -> usize {
    42 + 4 + (file_path.chars().count() + 1) * 2 + 4
}

/// Build the FilePathList for a boot option: HD node for `partition`,
/// FilePath node for `file_path` (e.g. `\EFI\NARF\narf-7.0.0.efi`),
/// end node. See [`build_device_path_into`] for the no-alloc form.
pub fn build_device_path(partition: &HdPartition, file_path: &str) -> Vec<u8> {
    let mut out = vec![0u8; device_path_len(file_path)];
    // Length was computed from the same inputs; cannot fail.
    let _ = build_device_path_into(partition, file_path, &mut out);
    out
}

/// No-alloc form of [`build_device_path`]: writes into `out` (at
/// least `device_path_len(file_path)` bytes) and returns the bytes
/// written.
pub fn build_device_path_into(
    partition: &HdPartition,
    file_path: &str,
    out: &mut [u8],
) -> Result<usize, LoadOptionError> {
    let len = device_path_len(file_path);
    if out.len() < len {
        return Err(LoadOptionError::TooSmall);
    }
    if 4 + (file_path.chars().count() + 1) * 2 > u16::MAX as usize {
        return Err(LoadOptionError::InvalidLength);
    }
    // HD node (UEFI 2.10 §10.3.5), 42 bytes.
    out[0] = device_path::MEDIA;
    out[1] = device_path::HD;
    out[2..4].copy_from_slice(&device_path::HD_NODE_LEN.to_le_bytes());
    out[4..8].copy_from_slice(&partition.number.to_le_bytes());
    out[8..16].copy_from_slice(&partition.start_lba.to_le_bytes());
    out[16..24].copy_from_slice(&partition.size_blocks.to_le_bytes());
    out[24..40].copy_from_slice(&partition.guid.0);
    out[40] = device_path::HD_FORMAT_GPT;
    out[41] = device_path::HD_SIGNATURE_GUID;
    // FilePath node (UEFI 2.10 §10.3.7).
    let mut off = 42;
    let node_len = 4 + (file_path.chars().count() + 1) * 2;
    out[off] = device_path::MEDIA;
    out[off + 1] = device_path::FILE_PATH;
    out[off + 2..off + 4].copy_from_slice(&(node_len as u16).to_le_bytes());
    off += 4;
    for c in file_path.chars() {
        let cp = if (c as u32) <= 0xFFFF {
            c as u16
        } else {
            b'?' as u16
        };
        out[off..off + 2].copy_from_slice(&cp.to_le_bytes());
        off += 2;
    }
    out[off..off + 2].copy_from_slice(&[0, 0]);
    off += 2;
    // End Entire Device Path node.
    out[off] = device_path::END;
    out[off + 1] = device_path::END_ENTIRE;
    out[off + 2..off + 4].copy_from_slice(&4u16.to_le_bytes());
    off += 4;
    debug_assert_eq!(off, len);
    Ok(off)
}

/// Encode a `BootOrder` value: the boot numbers as little-endian u16s
/// (UEFI 2.10 §3.1.2).
pub fn encode_boot_order(order: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(order.len() * 2);
    for n in order {
        out.extend_from_slice(&n.to_le_bytes());
    }
    out
}

/// Decode a `BootOrder` value. Odd-length input is rejected.
pub fn decode_boot_order(data: &[u8]) -> Result<Vec<u16>, LoadOptionError> {
    if data.len() % 2 != 0 {
        return Err(LoadOptionError::InvalidLength);
    }
    Ok(data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect())
}

/// Encode a `BootNext` value: a single boot number, little-endian.
pub fn encode_boot_next(boot_num: u16) -> [u8; 2] {
    boot_num.to_le_bytes()
}

/// The variable-name stem for a boot number: `Boot%04X`
/// (UEFI 2.10 §3.1.2).
pub fn boot_variable_name(boot_num: u16) -> String {
    format!("Boot{boot_num:04X}")
}

/// Parse a `Boot####` variable name back to its number; `None` for
/// anything else (`BootOrder`, `BootNext`, non-hex suffixes).
pub fn parse_boot_number(name: &str) -> Option<u16> {
    let suffix = name.strip_prefix("Boot")?;
    if suffix.len() != 4 {
        return None;
    }
    u16::from_str_radix(suffix, 16).ok()
}
