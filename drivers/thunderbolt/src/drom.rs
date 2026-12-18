// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Thunderbolt/USB4 DROM identity parse: vendor/device names,
//! vendor/device ids and the UID behind `unique_id`.
//!
//! Format and acceptance rules follow Linux
//! `drivers/thunderbolt/eeprom.c` (`tb_drom_header`,
//! `tb_drom_parse`, `tb_drom_parse_v1`, `usb4_drom_parse`,
//! `tb_drom_parse_entries`):
//!
//! - Header: byte 0 UID CRC8, bytes 1..9 UID, bytes 9..13 data
//!   CRC32, byte 13 `device_rom_revision`, bytes 14..16
//!   `data_len:12` (little-endian bitfield), then — TBT DROM
//!   only — vendor/model ids and revisions at bytes 16..22.
//!   `TB_DROM_DATA_START` is 13, `TB_DROM_HEADER_SIZE` 22,
//!   `USB4_DROM_HEADER_SIZE` 16.
//! - Total size must be exactly `data_len + 13`.
//! - Revision 3 is the USB4 DROM (16-byte header, no header
//!   vendor/model, UID not taken from the header — Linux reads it
//!   via `usb4_switch_read_uid`); every other revision parses as
//!   v1 (22-byte header), as Linux's fallthrough does.
//! - v1 UID CRC8 mismatch is fatal; data CRC32 mismatch is not
//!   (Linux warns and continues) — it is reported as
//!   [`Identity::data_crc_ok`] instead of failing the parse.
//! - Entries follow the header: `len` byte, then index:6 /
//!   port_disabled:1 / type:1. Generic index 1 = vendor name,
//!   2 = device name, 9 = USB4 product descriptor (fills
//!   vendor/device only when both are still unset). Port entries
//!   record disabled/dual-link state. A zero-length or overrunning
//!   entry is fatal, as in Linux.
//!
//! `unique_id` rendering follows Linux `unique_id_show`
//! (`%pUb` of `sw->uuid`) with the UID-derived UUID of
//! `tb_switch_set_uuid`: words `[uid_lo, uid_hi, 0xffffffff,
//! 0xffffffff]` (the ICM-compatible fill), printed as the
//! big-endian UUID text of those words' little-endian bytes.
//!
//! This module is the parser + identity record. The USB4
//! DROM-read router operation transport lives in
//! `topology::read_identity` (#3749), which fills
//! `Router::identity` during scan; EEPROM bit-bang (legacy
//! TBT) and the EFI `ThunderboltDROM` property remain
//! unimplemented, and a refused read leaves sysfs omitting
//! the identity attributes rather than fabricating them.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// `TB_DROM_DATA_START` (Linux eeprom.c): CRC-covered data begins
/// at byte 13; total DROM size is `data_len + 13`.
pub const DROM_DATA_START: usize = 13;
/// `TB_DROM_HEADER_SIZE`: TBT (v1) header, entries start here.
pub const DROM_HEADER_SIZE: usize = 22;
/// `USB4_DROM_HEADER_SIZE`: revision-3 header.
pub const USB4_DROM_HEADER_SIZE: usize = 16;

/// Why a DROM image was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Shorter than the fixed header fields.
    Truncated,
    /// `data_len + 13` does not equal the image size.
    SizeMismatch,
    /// v1 UID CRC8 mismatch (fatal in Linux).
    UidCrc,
    /// Entry with zero length or running past the image end.
    EntryOverrun,
    /// Port entry whose length is not the 8-byte struct size.
    PortEntrySize,
}

/// One DROM port entry (`tb_drom_entry_port`, 8 bytes).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PortEntry {
    pub index: u8,
    pub disabled: bool,
    pub link_nr: bool,
    pub has_dual_link_port: bool,
    pub dual_link_port_nr: u8,
    pub has_peer_port: bool,
    pub peer_port_nr: u8,
}

/// USB4 product descriptor (generic entry index 9,
/// `tb_drom_entry_desc`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProductDescriptor {
    pub bcd_usb_spec: u16,
    pub vendor: u16,
    pub device: u16,
    pub bcd_fw_revision: u16,
    pub tid: u32,
    pub hw_revision: u8,
}

/// Identity parsed from one router's DROM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// `device_rom_revision` (3 = USB4 DROM, otherwise v1 rules).
    pub revision: u8,
    /// Header UID; `None` for USB4 DROMs, whose UID Linux reads
    /// from hardware registers instead of the header.
    pub uid: Option<u64>,
    pub vendor: Option<u16>,
    pub device: Option<u16>,
    pub vendor_name: Option<String>,
    pub device_name: Option<String>,
    /// v1 header `model_rev` / `eeprom_rev`.
    pub model_rev: Option<u8>,
    pub eeprom_rev: Option<u8>,
    pub product: Option<ProductDescriptor>,
    pub ports: Vec<PortEntry>,
    /// Data CRC32 verdict; mismatch is non-fatal (Linux warns and
    /// continues), so it rides along instead of failing the parse.
    pub data_crc_ok: bool,
}

impl Identity {
    /// Linux `unique_id` text for a UID-derived UUID, when a UID
    /// is known. See module docs for the word fill and printing.
    pub fn unique_id(&self) -> Option<String> {
        self.uid.map(unique_id_from_uid)
    }
}

/// Render the UID-derived `unique_id` (Linux `tb_switch_set_uuid`
/// + `unique_id_show` `%pUb`).
pub fn unique_id_from_uid(uid: u64) -> String {
    let mut bytes = [0xffu8; 16];
    bytes[..8].copy_from_slice(&uid.to_le_bytes());
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    )
}

/// Linux `tb_crc8`: init 0xff, poly x^8+x^2+x+1 (7), MSB-first.
pub fn crc8(data: &[u8]) -> u8 {
    let mut val = 0xffu8;
    for &byte in data {
        val ^= byte;
        for _ in 0..8 {
            val = (val << 1) ^ if val & 0x80 != 0 { 7 } else { 0 };
        }
    }
    val
}

/// Linux `tb_crc32`: `~crc32c(~0, data, len)` — the standard
/// CRC-32C (Castagnoli, reflected poly 0x82F63B78, init/final
/// 0xffffffff).
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0x82F6_3B78 } else { 0 };
        }
    }
    !crc
}

fn name_string(data: &[u8]) -> Option<String> {
    // Linux kstrndup's the entry payload; names are NUL-padded
    // ASCII in practice. Take up to the first NUL and refuse
    // non-printable content rather than publishing garbage.
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let text = core::str::from_utf8(&data[..end]).ok()?;
    if text.is_empty() || !text.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return None;
    }
    Some(String::from(text))
}

/// Parse one DROM image under the Linux rules in the module docs.
pub fn parse(drom: &[u8]) -> Result<Identity, Error> {
    if drom.len() < DROM_HEADER_SIZE.min(USB4_DROM_HEADER_SIZE) || drom.len() < 16 {
        return Err(Error::Truncated);
    }
    let revision = drom[13];
    let data_len = (u16::from_le_bytes([drom[14], drom[15]]) & 0x0fff) as usize;
    if data_len + DROM_DATA_START != drom.len() {
        return Err(Error::SizeMismatch);
    }
    let usb4 = revision == 3;
    let header_size = if usb4 {
        USB4_DROM_HEADER_SIZE
    } else {
        DROM_HEADER_SIZE
    };
    if drom.len() < header_size {
        return Err(Error::Truncated);
    }
    let data_crc_ok = crc32c(&drom[DROM_DATA_START..])
        == u32::from_le_bytes([drom[9], drom[10], drom[11], drom[12]]);
    let mut identity = Identity {
        revision,
        uid: None,
        vendor: None,
        device: None,
        vendor_name: None,
        device_name: None,
        model_rev: None,
        eeprom_rev: None,
        product: None,
        ports: Vec::new(),
        data_crc_ok,
    };
    if !usb4 {
        if crc8(&drom[1..9]) != drom[0] {
            return Err(Error::UidCrc);
        }
        identity.uid = Some(u64::from_le_bytes([
            drom[1], drom[2], drom[3], drom[4], drom[5], drom[6], drom[7], drom[8],
        ]));
        identity.vendor = Some(u16::from_le_bytes([drom[16], drom[17]]));
        identity.device = Some(u16::from_le_bytes([drom[18], drom[19]]));
        identity.model_rev = Some(drom[20]);
        identity.eeprom_rev = Some(drom[21]);
    }
    // Entries: linked list from header_size to the image end.
    let mut pos = header_size;
    while pos < drom.len() {
        if pos + 1 == drom.len() {
            return Err(Error::EntryOverrun);
        }
        let len = drom[pos] as usize;
        if len == 0 || pos + len > drom.len() || len < 2 {
            return Err(Error::EntryOverrun);
        }
        let entry = &drom[pos..pos + len];
        let index = entry[1] & 0x3f;
        let port_disabled = entry[1] & 0x40 != 0;
        let is_port = entry[1] & 0x80 != 0;
        if is_port {
            if len != 8 {
                return Err(Error::PortEntrySize);
            }
            identity.ports.push(PortEntry {
                index,
                disabled: port_disabled,
                link_nr: entry[2] & 0x10 != 0,
                has_dual_link_port: entry[2] & 0x80 != 0,
                dual_link_port_nr: entry[3] & 0x3f,
                has_peer_port: entry[6] & 0x80 != 0,
                peer_port_nr: entry[7] & 0x3f,
            });
        } else {
            match index {
                1 => identity.vendor_name = name_string(&entry[2..]),
                2 => identity.device_name = name_string(&entry[2..]),
                9 if len >= 15 => {
                    let desc = ProductDescriptor {
                        bcd_usb_spec: u16::from_le_bytes([entry[2], entry[3]]),
                        vendor: u16::from_le_bytes([entry[4], entry[5]]),
                        device: u16::from_le_bytes([entry[6], entry[7]]),
                        bcd_fw_revision: u16::from_le_bytes([entry[8], entry[9]]),
                        tid: u32::from_le_bytes([entry[10], entry[11], entry[12], entry[13]]),
                        hw_revision: entry[14],
                    };
                    // Linux fills vendor/device from the descriptor
                    // only when both are still unset.
                    if identity.vendor.unwrap_or(0) == 0 && identity.device.unwrap_or(0) == 0 {
                        identity.vendor = Some(desc.vendor);
                        identity.device = Some(desc.device);
                    }
                    identity.product = Some(desc);
                }
                _ => {}
            }
        }
        pos += len;
    }
    Ok(identity)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Build a v1 DROM image with correct CRCs around `entries`.
    fn v1_drom(uid: u64, vendor: u16, device: u16, entries: &[u8]) -> Vec<u8> {
        let total = DROM_HEADER_SIZE + entries.len();
        let mut drom = alloc::vec![0u8; total];
        drom[1..9].copy_from_slice(&uid.to_le_bytes());
        drom[0] = crc8(&drom[1..9]);
        drom[13] = 1;
        let data_len = (total - DROM_DATA_START) as u16;
        drom[14..16].copy_from_slice(&data_len.to_le_bytes());
        drom[16..18].copy_from_slice(&vendor.to_le_bytes());
        drom[18..20].copy_from_slice(&device.to_le_bytes());
        drom[20] = 2;
        drom[21] = 3;
        drom[DROM_HEADER_SIZE..].copy_from_slice(entries);
        let crc = crc32c(&drom[DROM_DATA_START..]);
        drom[9..13].copy_from_slice(&crc.to_le_bytes());
        drom
    }

    fn generic(index: u8, data: &[u8]) -> Vec<u8> {
        let mut e = alloc::vec![(data.len() + 2) as u8, index];
        e.extend_from_slice(data);
        e
    }

    fn tb_drom_v1_identity_parse() -> TestResult {
        let mut entries = generic(1, b"Apple, Inc.\0");
        entries.extend(generic(2, b"Thunderbolt to FireWire Adapter\0"));
        // Port 1 entry: disabled, dual-link to port 2.
        entries.extend([8, 0x80 | 0x40 | 1, 0x80, 2, 0, 0, 0, 0]);
        let uid = 0x0001_0003_006f_37e0u64;
        let drom = v1_drom(uid, 0x0001, 0x8004, &entries);
        let id = match parse(&drom) {
            Ok(id) => id,
            Err(_) => return TestResult::Fail("tb: v1 DROM refused"),
        };
        let ok = id.uid == Some(uid)
            && id.vendor == Some(0x0001)
            && id.device == Some(0x8004)
            && id.vendor_name.as_deref() == Some("Apple, Inc.")
            && id.device_name.as_deref() == Some("Thunderbolt to FireWire Adapter")
            && id.model_rev == Some(2)
            && id.eeprom_rev == Some(3)
            && id.data_crc_ok
            && id.ports.len() == 1
            && id.ports[0].index == 1
            && id.ports[0].disabled
            && id.ports[0].has_dual_link_port
            && id.ports[0].dual_link_port_nr == 2
            // UID words [lo, hi, ffffffff, ffffffff] as %pUb text.
            && id.unique_id().as_deref()
                == Some("e0376f00-0300-0100-ffff-ffffffffffff");
        if !ok {
            return TestResult::Fail("tb: v1 DROM identity mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/thunderbolt/drom", tb_drom_v1_identity_parse);

    fn tb_drom_crc_and_size_rules() -> TestResult {
        let drom = v1_drom(0x1234, 1, 2, &generic(1, b"Vendor\0"));
        // UID CRC8 mismatch is fatal.
        let mut bad = drom.clone();
        bad[0] ^= 0xff;
        if parse(&bad) != Err(Error::UidCrc) {
            return TestResult::Fail("tb: UID CRC8 mismatch accepted");
        }
        // Data CRC32 mismatch parses, flagged (Linux continues).
        let mut bad = drom.clone();
        bad[9] ^= 0xff;
        match parse(&bad) {
            Ok(id) if !id.data_crc_ok => {}
            _ => return TestResult::Fail("tb: data CRC mismatch not flagged-and-parsed"),
        }
        // Size must equal data_len + 13 exactly.
        let mut bad = drom.clone();
        bad.push(0);
        if parse(&bad) != Err(Error::SizeMismatch) {
            return TestResult::Fail("tb: DROM size mismatch accepted");
        }
        // Zero-length entry overruns.
        let bad = v1_drom(0x1234, 1, 2, &[0, 1]);
        if parse(&bad) != Err(Error::EntryOverrun) {
            return TestResult::Fail("tb: zero-length DROM entry accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/thunderbolt/drom", tb_drom_crc_and_size_rules);

    fn tb_drom_usb4_product_descriptor() -> TestResult {
        // Revision 3: 16-byte header, descriptor entry 9 supplies
        // vendor/device, UID is not taken from the header.
        let mut desc = alloc::vec![15u8, 9];
        desc.extend(0x0400u16.to_le_bytes()); // bcdUSBSpec
        desc.extend(0x8086u16.to_le_bytes()); // idVendor
        desc.extend(0x9a1bu16.to_le_bytes()); // idProduct
        desc.extend(0x0100u16.to_le_bytes()); // bcdProductFWRevision
        desc.extend(0xdead_beefu32.to_le_bytes()); // TID
        desc.push(1); // productHWRevision
        let mut entries = generic(1, b"Intel\0");
        entries.extend(desc);
        let total = USB4_DROM_HEADER_SIZE + entries.len();
        let mut drom = alloc::vec![0u8; total];
        drom[13] = 3;
        let data_len = (total - DROM_DATA_START) as u16;
        drom[14..16].copy_from_slice(&data_len.to_le_bytes());
        drom[USB4_DROM_HEADER_SIZE..].copy_from_slice(&entries);
        let crc = crc32c(&drom[DROM_DATA_START..]);
        drom[9..13].copy_from_slice(&crc.to_le_bytes());
        let id = match parse(&drom) {
            Ok(id) => id,
            Err(_) => return TestResult::Fail("tb: USB4 DROM refused"),
        };
        let ok = id.revision == 3
            && id.uid.is_none()
            && id.unique_id().is_none()
            && id.vendor == Some(0x8086)
            && id.device == Some(0x9a1b)
            && id.vendor_name.as_deref() == Some("Intel")
            && id.product.map(|p| p.tid) == Some(0xdead_beef)
            && id.data_crc_ok;
        if !ok {
            return TestResult::Fail("tb: USB4 DROM identity mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/thunderbolt/drom", tb_drom_usb4_product_descriptor);
}

/// DROM identity publication: a zero vendor id or an implausible generation
/// is never published to sysfs, a missing UUID still publishes ids and
/// names, and a missing name publishes ids only. Nothing is invented to
/// fill a gap in the DROM.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TbDromIdentityInput {
    /// vendor id.
    pub vendor_id: u32,
    /// device id.
    pub device_id: u32,
    /// generation.
    pub generation: u32,
    /// uuid present.
    pub uuid_present: bool,
    /// name len.
    pub name_len: u32,
}

/// Outcome of the identity publication decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TbDromIdentityDecision {
    /// PublishFull.
    PublishFull,
    /// PublishWithoutUuid.
    PublishWithoutUuid,
    /// PublishIdsOnly.
    PublishIdsOnly,
    /// RefuseIdentity.
    RefuseIdentity,
}

/// Decide the tb drom identity outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_tb_drom_identity(input: TbDromIdentityInput) -> TbDromIdentityDecision {
    if input.vendor_id == 0 || input.generation == 0 || input.generation > 5 {
        return TbDromIdentityDecision::RefuseIdentity;
    }
    if input.name_len == 0 {
        return TbDromIdentityDecision::PublishIdsOnly;
    }
    if !input.uuid_present {
        return TbDromIdentityDecision::PublishWithoutUuid;
    }
    TbDromIdentityDecision::PublishFull
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn tb_drom_identity_decision_code(decision: TbDromIdentityDecision) -> u32 {
    match decision {
        TbDromIdentityDecision::PublishFull => 0,
        TbDromIdentityDecision::PublishWithoutUuid => 1,
        TbDromIdentityDecision::PublishIdsOnly => 2,
        TbDromIdentityDecision::RefuseIdentity => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn tb_drom_identity_is_refusal(decision: TbDromIdentityDecision) -> bool {
    matches!(decision, TbDromIdentityDecision::RefuseIdentity)
}

#[cfg(feature = "kernel-test")]
mod tb_drom_identity_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tb_drom_identity_wave3700() -> TestResult {
        if decide_tb_drom_identity(TbDromIdentityInput {
            vendor_id: 0,
            device_id: 1,
            generation: 4,
            uuid_present: true,
            name_len: 4,
        }) != TbDromIdentityDecision::RefuseIdentity
        {
            return TestResult::Fail("tb-drom-identity decision wrong");
        }
        if decide_tb_drom_identity(TbDromIdentityInput {
            vendor_id: 32902,
            device_id: 1,
            generation: 9,
            uuid_present: true,
            name_len: 4,
        }) != TbDromIdentityDecision::RefuseIdentity
        {
            return TestResult::Fail("tb-drom-identity decision wrong");
        }
        if decide_tb_drom_identity(TbDromIdentityInput {
            vendor_id: 32902,
            device_id: 1,
            generation: 4,
            uuid_present: true,
            name_len: 0,
        }) != TbDromIdentityDecision::PublishIdsOnly
        {
            return TestResult::Fail("tb-drom-identity decision wrong");
        }
        if decide_tb_drom_identity(TbDromIdentityInput {
            vendor_id: 32902,
            device_id: 1,
            generation: 4,
            uuid_present: false,
            name_len: 4,
        }) != TbDromIdentityDecision::PublishWithoutUuid
        {
            return TestResult::Fail("tb-drom-identity decision wrong");
        }
        if decide_tb_drom_identity(TbDromIdentityInput {
            vendor_id: 32902,
            device_id: 1,
            generation: 4,
            uuid_present: true,
            name_len: 4,
        }) != TbDromIdentityDecision::PublishFull
        {
            return TestResult::Fail("tb-drom-identity decision wrong");
        }
        if tb_drom_identity_decision_code(TbDromIdentityDecision::PublishFull) != 0 {
            return TestResult::Fail("tb-drom-identity decision code wrong");
        }
        if !tb_drom_identity_is_refusal(TbDromIdentityDecision::RefuseIdentity) {
            return TestResult::Fail("tb-drom-identity refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/thunderbolt/src", smoke_tb_drom_identity_wave3700);
}
