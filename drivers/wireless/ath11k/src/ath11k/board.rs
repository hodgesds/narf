// SPDX-License-Identifier: GPL-2.0-or-later AND BSD-3-Clause-Clear
// Copyright (c) 2018-2019 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Linux sources for portions of this file:
// - drivers/net/wireless/ath/ath11k/core.c (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath11k/core.c
//   Original authors: The Linux Foundation, Qualcomm Technologies, Inc. and/or its subsidiaries
// - drivers/net/wireless/ath/ath11k/core.h (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath11k/core.h
//   Original authors: The Linux Foundation, Qualcomm Technologies, Inc. and/or its subsidiaries
// - drivers/net/wireless/ath/ath11k/hw.h (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath11k/hw.h
//   Original authors: The Linux Foundation, Qualcomm Technologies, Inc. and/or its subsidiaries
// - drivers/net/wireless/ath/ath11k/qmi.h (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath11k/qmi.h
//   Original authors: The Linux Foundation, Qualcomm Technologies, Inc. and/or its subsidiaries
// Modified for NARF. Attribution updated 2026-12-04.
// License texts are in the repository LICENSES directory.

//! Board data: `board-2.bin` parsing, board-name strings and the
//! SMBIOS board-data-file variant — pure functions, no I/O.
//!
//! Ported from Linux `drivers/net/wireless/ath/ath11k/core.c`:
//!
//! - `__ath11k_core_create_board_name` (+ the `create_board_name` /
//!   `create_fallback_board_name` / `create_bus_type_board_name` /
//!   `create_chip_id_board_name` wrappers) → [`board_name`].
//! - `ath11k_core_fetch_board_data_api_n` +
//!   `ath11k_core_parse_bd_ie_board` → [`fetch_board_data_api_n`].
//! - `ath11k_core_check_cc_code_bdfext` → [`smbios_bdf_ext`].
//! - `ath11k_core_fetch_bdf` / `ath11k_core_fetch_regdb` — the search
//!   order, as data: [`bdf_search`], [`regdb_search`]. The QMI layer
//!   ([`super::wlfw`]) walks them against the firmware store.
//!
//! `board-2.bin` layout (`hw.h`):
//!
//! ```text
//! "QCA-ATH11K-BOARD\0" padded to 4 bytes (20)
//! repeated: struct ath11k_fw_ie { __le32 id; __le32 len; u8 data[len]; } padded to 4
//!   id 0 ATH11K_BD_IE_BOARD / 1 ATH11K_BD_IE_REGDB, data = sub-IEs:
//!     id 0 *_NAME  (the board-name string, no NUL)
//!     id 1 *_DATA  (the blob for the names that precede it)
//! ```
//!
//! References (BSD-3-Clause-Clear, citation + adaptation permitted):
//! `core.c`, `core.h` (`struct ath11k_smbios_bdf`,
//! `ATH11K_SMBIOS_*`), `hw.h` (`ATH11K_BOARD_MAGIC`, `struct
//! ath11k_fw_ie`, `enum ath11k_bd_ie_*`), `qmi.h`
//! (`ATH11K_QMI_BDF_EXT_STR_LENGTH`).

#![allow(dead_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "board_parser_tests.rs"]
mod parser_tests;

/// `ATH11K_BOARD_MAGIC`.
pub const ATH11K_BOARD_MAGIC: &[u8] = b"QCA-ATH11K-BOARD";
/// `ATH11K_BOARD_API2_FILE`.
pub const ATH11K_BOARD_API2_FILE: &str = "board-2.bin";
/// `ATH11K_DEFAULT_BOARD_FILE`.
pub const ATH11K_DEFAULT_BOARD_FILE: &str = "board.bin";
/// `ATH11K_DEFAULT_CAL_FILE`.
pub const ATH11K_DEFAULT_CAL_FILE: &str = "caldata.bin";
/// `ATH11K_M3_FILE`.
pub const ATH11K_M3_FILE: &str = "m3.bin";
/// `ATH11K_REGDB_FILE_NAME`.
pub const ATH11K_REGDB_FILE_NAME: &str = "regdb.bin";

/// `enum ath11k_bd_ie_type`.
pub const ATH11K_BD_IE_BOARD: u32 = 0;
pub const ATH11K_BD_IE_REGDB: u32 = 1;
/// `enum ath11k_bd_ie_board_type` / `ath11k_bd_ie_regdb_type` (same
/// values for both).
pub const ATH11K_BD_IE_BOARD_NAME: u32 = 0;
pub const ATH11K_BD_IE_BOARD_DATA: u32 = 1;
pub const ATH11K_BD_IE_REGDB_NAME: u32 = 0;
pub const ATH11K_BD_IE_REGDB_DATA: u32 = 1;

/// `sizeof(struct ath11k_fw_ie)`.
const FW_IE_HDR: usize = 8;

/// `BOARD_NAME_SIZE` — `scnprintf` keeps at most 199 characters.
pub const BOARD_NAME_SIZE: usize = 200;
/// `ATH11K_QMI_BDF_EXT_STR_LENGTH` — `target.bdf_ext` incl. its NUL.
pub const ATH11K_QMI_BDF_EXT_STR_LENGTH: usize = 0x20;

/// `ATH11K_SMBIOS_BDF_EXT_TYPE`.
pub const ATH11K_SMBIOS_BDF_EXT_TYPE: u8 = 0xF8;
/// `ATH11K_SMBIOS_BDF_EXT_LENGTH` (formatted area, strings excluded).
pub const ATH11K_SMBIOS_BDF_EXT_LENGTH: u8 = 0x9;
/// `ATH11K_SMBIOS_BDF_EXT_MAGIC`.
pub const ATH11K_SMBIOS_BDF_EXT_MAGIC: &[u8] = b"BDF_";
/// `enum ath11k_smbios_cc_type`.
pub const ATH11K_SMBIOS_CC_DISABLE: u8 = 0;
pub const ATH11K_SMBIOS_CC_ISO: u8 = 1;
pub const ATH11K_SMBIOS_CC_WW: u8 = 2;

/// `ath11k_bus_str(ATH11K_BUS_PCI)`.
pub const BUS_PCI: &str = "pci";
/// `ath11k_bus_str(ATH11K_BUS_AHB)`.
pub const BUS_AHB: &str = "ahb";

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

// ── Board names ────────────────────────────────────────────────────

/// `enum ath11k_bdf_name_type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BdfNameType {
    Full,
    BusName,
    ChipId,
}

/// The `ab->id` + `ab->qmi.target` fields a board name is built from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BoardId {
    /// `ab->id.bdf_search == ATH11K_BDF_SEARCH_BUS_AND_BOARD` (set by
    /// `ath11k_pci_probe` for WCN6855 only).
    pub search_bus_and_board: bool,
    pub vendor: u16,
    pub device: u16,
    pub subsystem_vendor: u16,
    pub subsystem_device: u16,
    pub chip_id: u32,
    pub board_id: u32,
    /// `target.bdf_ext` without its NUL (empty = no variant).
    pub bdf_ext: Vec<u8>,
    /// `ab->hif.bus == ATH11K_BUS_AHB` (`bus=ahb` in board names).
    pub ahb: bool,
}

/// `scnprintf` into a `BOARD_NAME_SIZE` buffer: at most 199 bytes.
fn truncate(mut s: String, size: usize) -> String {
    if s.len() >= size {
        // Every byte written is ASCII (format strings + hex/decimal +
        // a printable-ASCII variant), so any cut is a char boundary.
        s.truncate(size - 1);
    }
    s
}

/// `__ath11k_core_create_board_name(ab, name, BOARD_NAME_SIZE,
/// with_variant, name_type)`. `chip_id` / `board_id` print with `%d`,
/// i.e. as signed 32-bit.
pub fn board_name(id: &BoardId, with_variant: bool, name_type: BdfNameType) -> String {
    // char variant[9 + ATH11K_QMI_BDF_EXT_STR_LENGTH]
    let mut variant = String::new();
    if with_variant && !id.bdf_ext.is_empty() {
        let _ = write!(variant, ",variant=");
        for &b in &id.bdf_ext {
            variant.push(b as char);
        }
        variant = truncate(variant, 9 + ATH11K_QMI_BDF_EXT_STR_LENGTH);
    }
    let chip = id.chip_id as i32;
    let board = id.board_id as i32;
    let bus = if id.ahb { BUS_AHB } else { BUS_PCI };
    let mut s = String::new();
    if id.search_bus_and_board {
        match name_type {
            BdfNameType::Full => {
                let _ = write!(
                    s,
                    "bus={},vendor={:04x},device={:04x},subsystem-vendor={:04x},\
                     subsystem-device={:04x},qmi-chip-id={},qmi-board-id={}{}",
                    bus,
                    id.vendor,
                    id.device,
                    id.subsystem_vendor,
                    id.subsystem_device,
                    chip,
                    board,
                    variant
                );
            }
            BdfNameType::BusName => {
                let _ = write!(s, "bus={}", bus);
            }
            BdfNameType::ChipId => {
                let _ = write!(s, "bus={},qmi-chip-id={}", bus, chip);
            }
        }
    } else {
        let _ = write!(
            s,
            "bus={},qmi-chip-id={},qmi-board-id={}{}",
            bus, chip, board, variant
        );
    }
    truncate(s, BOARD_NAME_SIZE)
}

/// One step of a board-data search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoardSearch {
    /// `ath11k_core_fetch_board_data_api_n(.., name, ie, name_id,
    /// data_id)` on `board-2.bin`.
    Api2 { name: String, ie_id: u32 },
    /// `ath11k_core_fetch_board_data_api_1(.., file)`.
    Api1 { file: &'static str },
}

/// `ath11k_core_fetch_bdf`'s order: full name (with variant),
/// fallback name (no variant), chip-id name, then `board.bin`.
pub fn bdf_search(id: &BoardId) -> [BoardSearch; 4] {
    [
        BoardSearch::Api2 {
            name: board_name(id, true, BdfNameType::Full),
            ie_id: ATH11K_BD_IE_BOARD,
        },
        BoardSearch::Api2 {
            name: board_name(id, false, BdfNameType::Full),
            ie_id: ATH11K_BD_IE_BOARD,
        },
        BoardSearch::Api2 {
            name: board_name(id, false, BdfNameType::ChipId),
            ie_id: ATH11K_BD_IE_BOARD,
        },
        BoardSearch::Api1 {
            file: ATH11K_DEFAULT_BOARD_FILE,
        },
    ]
}

/// `ath11k_core_fetch_regdb`'s order: full name, `bus=<bus>`, then
/// `regdb.bin`.
pub fn regdb_search(id: &BoardId) -> [BoardSearch; 3] {
    [
        BoardSearch::Api2 {
            name: board_name(id, true, BdfNameType::Full),
            ie_id: ATH11K_BD_IE_REGDB,
        },
        BoardSearch::Api2 {
            name: board_name(id, false, BdfNameType::BusName),
            ie_id: ATH11K_BD_IE_REGDB,
        },
        BoardSearch::Api1 {
            file: ATH11K_REGDB_FILE_NAME,
        },
    ]
}

// ── board-2.bin ────────────────────────────────────────────────────

/// Why `fetch_board_data_api_n` failed, with the Linux return.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BoardError {
    /// Shorter than the 17-byte NUL-terminated magic ("file too
    /// short") — `-EINVAL`.
    ShortMagic,
    /// "found invalid board magic" — `-EINVAL`.
    BadMagic,
    /// Shorter than the 20-byte padded magic — `-EINVAL`.
    NoRoomAfterMagic,
    /// Top-level IE longer than the bytes left ("invalid length for
    /// board ie_id") — `-EINVAL`.
    BadIeLength {
        ie_id: u32,
        ie_len: usize,
        len: usize,
    },
    /// Sub-IE longer than its parent ("invalid %s length") —
    /// `-EINVAL`.
    BadSubIeLength { buf_len: usize, need: usize },
    /// No matching name, or a matching name with no data after it
    /// (`-ENODATA` via the `!bd->data || !bd->len` check).
    NoData,
}

impl BoardError {
    /// The negative Linux errno, as a positive number.
    pub fn errno(self) -> i32 {
        match self {
            BoardError::NoData => 61, // ENODATA
            _ => 22,                  // EINVAL
        }
    }
}

/// `ath11k_core_parse_bd_ie_board`: walk the sub-IEs of one top-level
/// IE. `Ok(Some(range))` = the data IE after a matching name;
/// `Ok(None)` = `-ENOENT` (no match). A name match is never reset by
/// a later non-matching name — the first data IE after any match is
/// taken, exactly as Linux does.
fn parse_bd_ie_board(
    file: &[u8],
    start: usize,
    mut buf_len: usize,
    boardname: &[u8],
    name_id: u32,
    data_id: u32,
) -> Result<Option<(usize, usize)>, BoardError> {
    let mut pos = start;
    let mut name_match_found = false;
    while buf_len > FW_IE_HDR {
        let board_ie_id = le32(file, pos);
        let mut board_ie_len = le32(file, pos + 4) as usize;
        let data = pos + FW_IE_HDR;
        buf_len -= FW_IE_HDR;
        pos += FW_IE_HDR;

        if buf_len < align4(board_ie_len) {
            return Err(BoardError::BadSubIeLength {
                buf_len,
                need: align4(board_ie_len),
            });
        }

        if board_ie_id == name_id {
            if board_ie_len == boardname.len() && &file[data..data + board_ie_len] == boardname {
                name_match_found = true;
            }
        } else if board_ie_id == data_id && name_match_found {
            return Ok(Some((data, board_ie_len)));
        }
        // (Linux warns "unknown %s id found" for any other id.)
        board_ie_len = align4(board_ie_len);
        buf_len -= board_ie_len;
        pos += board_ie_len;
    }
    Ok(None)
}

/// `ath11k_core_fetch_board_data_api_n` on the bytes of
/// `board-2.bin`: the `(offset, len)` of the data IE for `boardname`
/// inside top-level IEs of type `ie_id_match`. A zero-length match is
/// [`BoardError::NoData`], as Linux's final `!bd->len` check makes it.
pub fn fetch_board_data_api_n(
    file: &[u8],
    boardname: &[u8],
    ie_id_match: u32,
    name_id: u32,
    data_id: u32,
) -> Result<(usize, usize), BoardError> {
    // magic has an extra NUL byte
    let magic_len = ATH11K_BOARD_MAGIC.len() + 1;
    if file.len() < magic_len {
        return Err(BoardError::ShortMagic);
    }
    if &file[..ATH11K_BOARD_MAGIC.len()] != ATH11K_BOARD_MAGIC || file[magic_len - 1] != 0 {
        return Err(BoardError::BadMagic);
    }
    let magic_len = align4(magic_len);
    if file.len() < magic_len {
        return Err(BoardError::NoRoomAfterMagic);
    }
    let mut pos = magic_len;
    let mut len = file.len() - magic_len;
    let mut found = None;
    while len > FW_IE_HDR {
        let ie_id = le32(file, pos);
        let mut ie_len = le32(file, pos + 4) as usize;
        len -= FW_IE_HDR;
        pos += FW_IE_HDR;
        if len < align4(ie_len) {
            return Err(BoardError::BadIeLength { ie_id, ie_len, len });
        }
        if ie_id == ie_id_match {
            if let Some(r) = parse_bd_ie_board(file, pos, ie_len, boardname, name_id, data_id)? {
                found = Some(r);
                break;
            }
        }
        ie_len = align4(ie_len);
        len -= ie_len;
        pos += ie_len;
    }
    match found {
        Some((off, n)) if n != 0 => Ok((off, n)),
        _ => Err(BoardError::NoData),
    }
}

/// One `struct ath11k_fw_ie`: `(id, data)`.
pub type FwIe = (u32, Vec<u8>);

/// Build a `board-2.bin` image (for tests and tooling): magic, then
/// one top-level IE per `(ie_id, [(sub_id, bytes)])`, each padded.
pub fn build_board2(ies: &[(u32, Vec<FwIe>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(ATH11K_BOARD_MAGIC);
    out.push(0);
    out.resize(align4(out.len()), 0);
    for (id, subs) in ies {
        let mut body = Vec::new();
        for (sid, data) in subs {
            body.extend_from_slice(&sid.to_le_bytes());
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(data);
            body.resize(align4(body.len()), 0);
        }
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out.resize(align4(out.len()), 0);
    }
    out
}

// ── SMBIOS variant ─────────────────────────────────────────────────

// SMBIOS BDF identification (`SmbiosBdf`, `smbios_bdf_ext`,
// `check_smbios`/`check_smbios_in`) promoted to
// `narf_drivers_wireless_ath_core::board` (shared with ath10k); re-exported
// so this module's callers resolve them.
#[cfg(feature = "builtin")]
pub use narf_drivers_wireless_ath_core::board::{check_smbios, check_smbios_in};
pub use narf_drivers_wireless_ath_core::board::{smbios_bdf_ext, SmbiosBdf};

/// `ath11k_core_check_smbios` in the module build: the firmware's SMBIOS
/// table through `narf_smbios_read`, walked the way `dmi_walk` walks it
/// (formatted area, then its string set up to the double NUL), each
/// structure handed to the shared parser. Empty without a table.
#[cfg(feature = "module")]
pub fn check_smbios() -> SmbiosBdf {
    check_smbios_in_bytes(&super::platform::smbios_table())
}

/// The table walk behind [`check_smbios`], over raw structure-table bytes.
#[cfg(feature = "module")]
pub fn check_smbios_in_bytes(table: &[u8]) -> SmbiosBdf {
    /// SMBIOS type 127: end of table.
    const END_OF_TABLE: u8 = 127;
    let mut state = SmbiosBdf::default();
    let mut at = 0usize;
    while at + 4 <= table.len() {
        let len = usize::from(table[at + 1]);
        if len < 4 || at + len > table.len() {
            break;
        }
        // The string set ends at the first double NUL after the formatted
        // area (an empty set is just the double NUL).
        let mut end = at + len;
        while end + 1 < table.len() && !(table[end] == 0 && table[end + 1] == 0) {
            end += 1;
        }
        let end = (end + 2).min(table.len());
        smbios_bdf_ext(&table[at..end], &mut state);
        if table[at] == END_OF_TABLE {
            break;
        }
        at = end;
    }
    state
}

// ── Devicetree variant / fixed memory ─────────────────────────────

/// What `ath11k_core_check_dt` and `ath11k_pci_probe` take from the PCI
/// function's Devicetree node (`pci_set_of_node`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DtFacts {
    /// `qcom,calibration-variant`, else `qcom,ath11k-calibration-variant`,
    /// as `strscpy` copies it into `target.bdf_ext` (at most 31 bytes);
    /// `None` = neither property (Linux `-ENODATA`).
    pub variant: Option<Vec<u8>>,
    /// `of_property_present(node, "memory-region")`
    /// (`ATH11K_FLAG_FIXED_MEM_RGN`).
    pub memory_region: bool,
    /// The first `memory-region` entry resolved to its `/reserved-memory`
    /// (base, size) (`of_reserved_mem_region_to_resource(np, 0)`).
    pub reserved: Option<(u64, u64)>,
}

#[cfg(feature = "builtin")]
/// `of_property_read_string`: the bytes before the first NUL; a value
/// without a terminating NUL is `-EILSEQ` (ignored).
fn dt_string(value: &[u8]) -> Option<&[u8]> {
    value.iter().position(|b| *b == 0).map(|end| &value[..end])
}

#[cfg(feature = "builtin")]
/// `ath11k_core_check_dt` + the `memory-region` probe over one node.
pub fn dt_facts_from_props(blob: &[u8], props: narf_firmware_fdt::PropIter<'_>) -> DtFacts {
    let (mut primary, mut legacy, mut region) = (None, None, None);
    for (name, value) in props {
        match name {
            "qcom,calibration-variant" => primary = dt_string(value),
            "qcom,ath11k-calibration-variant" => legacy = dt_string(value),
            "memory-region" => region = Some(value),
            _ => {}
        }
    }
    let variant = primary.or(legacy).map(|v| {
        // strscpy(bdf_ext, variant, 32): truncation keeps 31 bytes.
        v[..v.len().min(ATH11K_QMI_BDF_EXT_STR_LENGTH - 1)].to_vec()
    });
    let reserved = region
        .and_then(|_| narf_firmware_fdt::memory_region_phandle(props, 0))
        .and_then(|phandle| narf_firmware_fdt::reserved_memory_region(blob, phandle));
    DtFacts {
        variant,
        memory_region: region.is_some(),
        reserved,
    }
}

#[cfg(feature = "builtin")]
/// The node of PCI function `devfns` (root-bus hop first) under PCI
/// `domain` in `blob`; `None` = no unique node (`-ENOENT`).
pub fn dt_facts_in(blob: &[u8], domain: u16, devfns: &[u8]) -> Option<DtFacts> {
    let mut facts = None;
    narf_firmware_fdt::for_pci_function(blob, domain, devfns, |_, props, _| {
        facts = Some(dt_facts_from_props(blob, props));
    });
    facts
}

#[cfg(feature = "builtin")]
/// `DtFacts` for a probed PCI function from the boot Devicetree
/// (`narf_bus::boot_dtb`); `None` without a DTB (x86_64, QEMU `-kernel`
/// without `-dtb`) or without a node for this function.
pub fn dt_facts(device: &narf_bus::BusDevice) -> Option<DtFacts> {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
        return None;
    };
    let devfns = narf_bus::pci::devfn_path(device)?;
    let phys = narf_bus::boot_dtb()?;
    // SAFETY: the boot path reserved the firmware DTB in RAM covered by
    // the kernel direct map; `discover` validates the header and bounds
    // every slice by the blob's own `totalsize` (capped here).
    let blob = unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }?;
    dt_facts_in(blob, addr.segment, &devfns)
}

/// `ath11k_qmi_request_target_cap`: `ath11k_core_check_smbios` first, then
/// `ath11k_core_check_dt`, whose variant (when present) replaces it.
pub fn bdf_ext(smbios: Vec<u8>, dt: Option<&DtFacts>) -> Vec<u8> {
    match dt.and_then(|d| d.variant.clone()) {
        Some(variant) => variant,
        None => smbios,
    }
}
