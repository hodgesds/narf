// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) International Business Machines Corp., 2006
// Linux sources for portions of this file:
// - drivers/mtd/ubi/ubi-media.h (GPL-2.0+ OR BSD-3-Clause)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/ubi-media.h
//   Original authors: Artem Bityutskiy, Thomas Gleixner, Frank Haverkamp,
//   Oliver Lohmann, Andreas Arnez
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! UBI on-flash format (`ubi-media.h`).
//!
//! Every good physical eraseblock starts with a 64-byte erase-counter
//! (EC) header; a mapped one also carries a 64-byte volume-identifier
//! (VID) header at the VID header offset. The layout volume holds
//! the volume table, an array of 172-byte records. All integers are
//! big-endian and every structure ends in a CRC-32 of the bytes
//! before it, seeded with [`UBI_CRC32_INIT`].

/// `UBI_VERSION`.
pub const UBI_VERSION: u8 = 1;
/// `UBI_MAX_ERASECOUNTER`.
pub const UBI_MAX_ERASECOUNTER: i64 = 0x7FFF_FFFF;
/// `UBI_CRC32_INIT`.
pub const UBI_CRC32_INIT: u32 = 0xFFFF_FFFF;
/// `UBI_EC_HDR_MAGIC` ("UBI#").
pub const UBI_EC_HDR_MAGIC: u32 = 0x5542_4923;
/// `UBI_VID_HDR_MAGIC` ("UBI!").
pub const UBI_VID_HDR_MAGIC: u32 = 0x5542_4921;

/// `UBI_VID_DYNAMIC`.
pub const UBI_VID_DYNAMIC: u8 = 1;
/// `UBI_VID_STATIC`.
pub const UBI_VID_STATIC: u8 = 2;

/// `UBI_VTBL_AUTORESIZE_FLG`.
pub const UBI_VTBL_AUTORESIZE_FLG: u8 = 0x01;
/// `UBI_VTBL_SKIP_CRC_CHECK_FLG`.
pub const UBI_VTBL_SKIP_CRC_CHECK_FLG: u8 = 0x02;

/// `UBI_COMPAT_DELETE`.
pub const UBI_COMPAT_DELETE: u8 = 1;
/// `UBI_COMPAT_RO`.
pub const UBI_COMPAT_RO: u8 = 2;
/// `UBI_COMPAT_PRESERVE`.
pub const UBI_COMPAT_PRESERVE: u8 = 4;
/// `UBI_COMPAT_REJECT`.
pub const UBI_COMPAT_REJECT: u8 = 5;

/// `UBI_EC_HDR_SIZE`.
pub const UBI_EC_HDR_SIZE: usize = 64;
/// `UBI_VID_HDR_SIZE`.
pub const UBI_VID_HDR_SIZE: usize = 64;
/// `UBI_EC_HDR_SIZE_CRC`.
pub const UBI_EC_HDR_SIZE_CRC: usize = UBI_EC_HDR_SIZE - 4;
/// `UBI_VID_HDR_SIZE_CRC`.
pub const UBI_VID_HDR_SIZE_CRC: usize = UBI_VID_HDR_SIZE - 4;

/// `UBI_INT_VOL_COUNT`.
pub const UBI_INT_VOL_COUNT: usize = 1;
/// `UBI_INTERNAL_VOL_START`.
pub const UBI_INTERNAL_VOL_START: u32 = 0x7FFF_FFFF - 4096;
/// `UBI_LAYOUT_VOLUME_ID`.
pub const UBI_LAYOUT_VOLUME_ID: u32 = UBI_INTERNAL_VOL_START;
/// `UBI_LAYOUT_VOLUME_TYPE`.
pub const UBI_LAYOUT_VOLUME_TYPE: u8 = UBI_VID_DYNAMIC;
/// `UBI_LAYOUT_VOLUME_ALIGN`.
pub const UBI_LAYOUT_VOLUME_ALIGN: u32 = 1;
/// `UBI_LAYOUT_VOLUME_EBS`.
pub const UBI_LAYOUT_VOLUME_EBS: u32 = 2;
/// `UBI_LAYOUT_VOLUME_NAME`.
pub const UBI_LAYOUT_VOLUME_NAME: &str = "layout volume";
/// `UBI_LAYOUT_VOLUME_COMPAT`.
pub const UBI_LAYOUT_VOLUME_COMPAT: u8 = UBI_COMPAT_REJECT;
/// `UBI_FM_SB_VOLUME_ID`: fastmap super block volume.
pub const UBI_FM_SB_VOLUME_ID: u32 = UBI_LAYOUT_VOLUME_ID + 1;
/// `UBI_FM_DATA_VOLUME_ID`: fastmap data volume.
pub const UBI_FM_DATA_VOLUME_ID: u32 = UBI_LAYOUT_VOLUME_ID + 2;

/// `UBI_MAX_VOLUMES`.
pub const UBI_MAX_VOLUMES: u32 = 128;
/// `UBI_VOL_NAME_MAX`.
pub const UBI_VOL_NAME_MAX: usize = 127;
/// `UBI_VTBL_RECORD_SIZE`.
pub const UBI_VTBL_RECORD_SIZE: usize = 172;
/// `UBI_VTBL_RECORD_SIZE_CRC`.
pub const UBI_VTBL_RECORD_SIZE_CRC: usize = UBI_VTBL_RECORD_SIZE - 4;

/// CRC-32 as UBI computes it: `crc32(UBI_CRC32_INIT, buf, len)`, the
/// little-endian (reflected) polynomial 0xEDB88320 with no final
/// inversion.
pub fn crc32(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = (crc >> 8) ^ CRC_TABLE[usize::from(crc as u8 ^ b)];
    }
    crc
}

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC_TABLE: [u32; 256] = crc_table();

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn be64(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_be_bytes(v)
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// `struct ubi_ec_hdr`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EcHdr {
    /// `magic`.
    pub magic: u32,
    /// `version`.
    pub version: u8,
    /// `ec`.
    pub ec: u64,
    /// `vid_hdr_offset`.
    pub vid_hdr_offset: u32,
    /// `data_offset`.
    pub data_offset: u32,
    /// `image_seq`.
    pub image_seq: u32,
    /// `hdr_crc`.
    pub hdr_crc: u32,
}

impl EcHdr {
    /// Decode the first [`UBI_EC_HDR_SIZE`] bytes of `b`.
    pub fn parse(b: &[u8]) -> Self {
        Self {
            magic: be32(b, 0),
            version: b[4],
            ec: be64(b, 8),
            vid_hdr_offset: be32(b, 16),
            data_offset: be32(b, 20),
            image_seq: be32(b, 24),
            hdr_crc: be32(b, 60),
        }
    }

    /// Encode into `b` (at least [`UBI_EC_HDR_SIZE`] bytes), padding
    /// zeroed, with a fresh `hdr_crc` (`ubi_io_write_ec_hdr()`).
    pub fn encode(&self, b: &mut [u8]) {
        b[..UBI_EC_HDR_SIZE].fill(0);
        put32(b, 0, self.magic);
        b[4] = self.version;
        b[8..16].copy_from_slice(&self.ec.to_be_bytes());
        put32(b, 16, self.vid_hdr_offset);
        put32(b, 20, self.data_offset);
        put32(b, 24, self.image_seq);
        let crc = crc32(UBI_CRC32_INIT, &b[..UBI_EC_HDR_SIZE_CRC]);
        put32(b, 60, crc);
    }
}

/// `struct ubi_vid_hdr`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VidHdr {
    /// `magic`.
    pub magic: u32,
    /// `version`.
    pub version: u8,
    /// `vol_type` ([`UBI_VID_DYNAMIC`] or [`UBI_VID_STATIC`]).
    pub vol_type: u8,
    /// `copy_flag`: the LEB was copied (wear-leveling, recovery or
    /// an atomic change) and `data_crc` covers `data_size` bytes.
    pub copy_flag: u8,
    /// `compat`.
    pub compat: u8,
    /// `vol_id`.
    pub vol_id: u32,
    /// `lnum`.
    pub lnum: u32,
    /// `data_size`.
    pub data_size: u32,
    /// `used_ebs`.
    pub used_ebs: u32,
    /// `data_pad`.
    pub data_pad: u32,
    /// `data_crc`.
    pub data_crc: u32,
    /// `sqnum`.
    pub sqnum: u64,
    /// `hdr_crc`.
    pub hdr_crc: u32,
}

impl VidHdr {
    /// Decode the first [`UBI_VID_HDR_SIZE`] bytes of `b`.
    pub fn parse(b: &[u8]) -> Self {
        Self {
            magic: be32(b, 0),
            version: b[4],
            vol_type: b[5],
            copy_flag: b[6],
            compat: b[7],
            vol_id: be32(b, 8),
            lnum: be32(b, 12),
            data_size: be32(b, 20),
            used_ebs: be32(b, 24),
            data_pad: be32(b, 28),
            data_crc: be32(b, 32),
            sqnum: be64(b, 40),
            hdr_crc: be32(b, 60),
        }
    }

    /// Encode into `b` with the magic, version and a fresh `hdr_crc`
    /// (`ubi_io_write_vid_hdr()`).
    pub fn encode(&self, b: &mut [u8]) {
        b[..UBI_VID_HDR_SIZE].fill(0);
        put32(b, 0, UBI_VID_HDR_MAGIC);
        b[4] = UBI_VERSION;
        b[5] = self.vol_type;
        b[6] = self.copy_flag;
        b[7] = self.compat;
        put32(b, 8, self.vol_id);
        put32(b, 12, self.lnum);
        put32(b, 20, self.data_size);
        put32(b, 24, self.used_ebs);
        put32(b, 28, self.data_pad);
        put32(b, 32, self.data_crc);
        b[40..48].copy_from_slice(&self.sqnum.to_be_bytes());
        let crc = crc32(UBI_CRC32_INIT, &b[..UBI_VID_HDR_SIZE_CRC]);
        put32(b, 60, crc);
    }
}

/// `struct ubi_vtbl_record`, kept as its raw bytes so the CRC and
/// the empty-record comparison of `vtbl_check()` see padding too.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct VtblRecord(pub [u8; UBI_VTBL_RECORD_SIZE]);

impl core::fmt::Debug for VtblRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VtblRecord")
            .field("reserved_pebs", &self.reserved_pebs())
            .field("vol_type", &self.vol_type())
            .field("name", &self.name())
            .finish()
    }
}

impl VtblRecord {
    /// `empty_vtbl_record`: all zeroes with the CRC of the zeroes.
    pub fn empty() -> Self {
        let mut r = Self([0; UBI_VTBL_RECORD_SIZE]);
        r.update_crc();
        r
    }

    /// A zeroed record without a CRC (`memset(&vtbl_rec, 0, ...)`).
    pub fn zeroed() -> Self {
        Self([0; UBI_VTBL_RECORD_SIZE])
    }

    /// `reserved_pebs`.
    pub fn reserved_pebs(&self) -> i32 {
        be32(&self.0, 0) as i32
    }
    /// Set `reserved_pebs`.
    pub fn set_reserved_pebs(&mut self, v: u32) {
        put32(&mut self.0, 0, v);
    }
    /// `alignment`.
    pub fn alignment(&self) -> i32 {
        be32(&self.0, 4) as i32
    }
    /// Set `alignment`.
    pub fn set_alignment(&mut self, v: u32) {
        put32(&mut self.0, 4, v);
    }
    /// `data_pad`.
    pub fn data_pad(&self) -> i32 {
        be32(&self.0, 8) as i32
    }
    /// Set `data_pad`.
    pub fn set_data_pad(&mut self, v: u32) {
        put32(&mut self.0, 8, v);
    }
    /// `vol_type`.
    pub fn vol_type(&self) -> u8 {
        self.0[12]
    }
    /// Set `vol_type`.
    pub fn set_vol_type(&mut self, v: u8) {
        self.0[12] = v;
    }
    /// `upd_marker`.
    pub fn upd_marker(&self) -> u8 {
        self.0[13]
    }
    /// Set `upd_marker`.
    pub fn set_upd_marker(&mut self, v: u8) {
        self.0[13] = v;
    }
    /// `name_len`.
    pub fn name_len(&self) -> i16 {
        i16::from_be_bytes([self.0[14], self.0[15]])
    }
    /// The 128-byte `name` field.
    pub fn name_field(&self) -> &[u8] {
        &self.0[16..16 + UBI_VOL_NAME_MAX + 1]
    }
    /// The name, `name_len` bytes long (lossy for non-UTF-8).
    pub fn name(&self) -> alloc::string::String {
        let len = (self.name_len().max(0) as usize).min(UBI_VOL_NAME_MAX + 1);
        alloc::string::String::from_utf8_lossy(&self.name_field()[..len]).into_owned()
    }
    /// Set `name_len` and `name`, zeroing the rest of the field.
    pub fn set_name(&mut self, name: &[u8]) {
        let n = name.len().min(UBI_VOL_NAME_MAX);
        self.0[14..16].copy_from_slice(&(n as u16).to_be_bytes());
        self.0[16..16 + UBI_VOL_NAME_MAX + 1].fill(0);
        self.0[16..16 + n].copy_from_slice(&name[..n]);
    }
    /// `flags`.
    pub fn flags(&self) -> u8 {
        self.0[144]
    }
    /// Set `flags`.
    pub fn set_flags(&mut self, v: u8) {
        self.0[144] = v;
    }
    /// `crc`.
    pub fn crc(&self) -> u32 {
        be32(&self.0, UBI_VTBL_RECORD_SIZE_CRC)
    }
    /// The CRC the record should carry.
    pub fn calc_crc(&self) -> u32 {
        crc32(UBI_CRC32_INIT, &self.0[..UBI_VTBL_RECORD_SIZE_CRC])
    }
    /// Recompute `crc` (`ubi_change_vtbl_record()`).
    pub fn update_crc(&mut self) {
        let crc = self.calc_crc();
        put32(&mut self.0, UBI_VTBL_RECORD_SIZE_CRC, crc);
    }
}
