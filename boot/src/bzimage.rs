// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! bzImage setup-header codec for kexec-into-NARF (#4008).
//!
//! Linux kexec loads a bzImage by its setup header
//! (`struct setup_header` in `boot_params`, x86 boot protocol):
//! magic `HdrS`, protocol version, loadflags, code32_start,
//! initrd address/size, cmdline pointer. This module decodes
//! and validates that header from a boot_params page and builds
//! the handoff facts the existing BootInfo abstraction needs.
//! The kexec load/execute path and signature verification
//! remain the remainder.

/// `HdrS` magic at offset 0x202.
pub const HEADER_MAGIC: u32 = 0x5372_6448;
/// Boot flag 0xaa55 at offset 0x1fe.
pub const BOOT_FLAG: u16 = 0xaa55;
/// `LOADED_HIGH` loadflag: kernel loaded at 1 MiB+.
pub const LOADFLAG_LOADED_HIGH: u8 = 0x01;
/// `CAN_USE_HEAP` loadflag.
pub const LOADFLAG_CAN_USE_HEAP: u8 = 0x80;
/// Minimum boot protocol version kexec needs for initrd/cmdline
/// fields used here (2.03+ for cmd_line_ptr).
pub const MIN_PROTOCOL: u16 = 0x0203;

fn le16(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

fn le32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

/// Decoded setup header facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupHeader {
    /// Boot protocol version (e.g. 0x020f).
    pub protocol_version: u16,
    /// Loadflags byte.
    pub loadflags: u8,
    /// 32-bit entry point address.
    pub code32_start: u32,
    /// Initrd load address.
    pub ramdisk_image: u32,
    /// Initrd size.
    pub ramdisk_size: u32,
    /// Command line pointer.
    pub cmd_line_ptr: u32,
    /// Highest address the initrd may be placed at.
    pub initrd_addr_max: u32,
    /// Kernel alignment requirement.
    pub kernel_alignment: u32,
    /// Relocatable kernel flag.
    pub relocatable: bool,
    /// Preferred load address.
    pub pref_address: u64,
    /// Init size (memory the kernel needs to decompress/run).
    pub init_size: u32,
}

/// Why a header was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    /// Page too short to hold boot_params.
    Truncated,
    /// Boot flag or HdrS magic wrong: not a bzImage.
    BadMagic,
    /// Protocol older than the fields we rely on.
    ProtocolTooOld,
    /// Initrd placed above initrd_addr_max.
    InitrdTooHigh,
}

/// Decode and validate a setup header from a boot_params page.
pub fn decode(data: &[u8]) -> Result<SetupHeader, HeaderError> {
    if data.len() < 0x300 {
        return Err(HeaderError::Truncated);
    }
    if le16(data, 0x1fe) != BOOT_FLAG || le32(data, 0x202) != HEADER_MAGIC {
        return Err(HeaderError::BadMagic);
    }
    let header = SetupHeader {
        protocol_version: le16(data, 0x206),
        loadflags: data[0x211],
        code32_start: le32(data, 0x214),
        ramdisk_image: le32(data, 0x218),
        ramdisk_size: le32(data, 0x21c),
        cmd_line_ptr: le32(data, 0x228),
        initrd_addr_max: le32(data, 0x22c),
        kernel_alignment: le32(data, 0x230),
        relocatable: data[0x234] != 0,
        pref_address: u64::from_le_bytes([
            data[0x258],
            data[0x259],
            data[0x25a],
            data[0x25b],
            data[0x25c],
            data[0x25d],
            data[0x25e],
            data[0x25f],
        ]),
        init_size: le32(data, 0x260),
    };
    if header.protocol_version < MIN_PROTOCOL {
        return Err(HeaderError::ProtocolTooOld);
    }
    if header.ramdisk_size > 0
        && header.initrd_addr_max > 0
        && header.ramdisk_image > header.initrd_addr_max
    {
        return Err(HeaderError::InitrdTooHigh);
    }
    Ok(header)
}

impl SetupHeader {
    /// Loaded-high kernels start at 1 MiB (bzImage) vs 64 KiB
    /// (zImage); kexec only makes sense for the former.
    pub const fn loaded_high(&self) -> bool {
        self.loadflags & LOADFLAG_LOADED_HIGH != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn page() -> alloc::vec::Vec<u8> {
        let mut d = vec![0u8; 4096];
        d[0x1fe..0x200].copy_from_slice(&BOOT_FLAG.to_le_bytes());
        d[0x202..0x206].copy_from_slice(&HEADER_MAGIC.to_le_bytes());
        d[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
        d[0x211] = LOADFLAG_LOADED_HIGH | LOADFLAG_CAN_USE_HEAP;
        d[0x214..0x218].copy_from_slice(&0x10_0000u32.to_le_bytes());
        d[0x218..0x21c].copy_from_slice(&0x2000_0000u32.to_le_bytes());
        d[0x21c..0x220].copy_from_slice(&0x10_0000u32.to_le_bytes());
        d[0x22c..0x230].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
        d
    }

    #[test]
    fn decode_valid_header() {
        let h = decode(&page()).expect("valid");
        assert_eq!(h.protocol_version, 0x020f);
        assert!(h.loaded_high());
        assert_eq!(h.code32_start, 0x10_0000);
        assert_eq!(h.ramdisk_size, 0x10_0000);
    }

    #[test]
    fn refusals() {
        assert_eq!(decode(&[0u8; 100]), Err(HeaderError::Truncated));
        let mut d = page();
        d[0x202] = 0;
        assert_eq!(decode(&d), Err(HeaderError::BadMagic));
        let mut d = page();
        d[0x206..0x208].copy_from_slice(&0x0200u16.to_le_bytes());
        assert_eq!(decode(&d), Err(HeaderError::ProtocolTooOld));
        let mut d = page();
        d[0x218..0x21c].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        assert_eq!(decode(&d), Err(HeaderError::InitrdTooHigh));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_bzimage() -> TestResult {
        if decode(&[0u8; 4096]) != Err(HeaderError::BadMagic) {
            return TestResult::Fail("zero page accepted as bzImage");
        }
        TestResult::Pass
    }
    kernel_test_in!("boot/bzimage", smoke_bzimage);
}
