// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Realtek USB Bluetooth firmware setup (every USB chip Linux's
//! `btrtl` knows: 8723A/B/D, 8821A/C, 8761A/BU/CU, 8822B/C,
//! 8852A/B/BT/C, 8851B, 8922A).
//!
//! Realtek controllers boot a ROM patcher: the host identifies the
//! chip, reads the ROM version, selects the matching patch from the
//! vendor firmware file, and downloads it with HCI vendor opcode
//! 0xFC20. Only after the download does the controller answer
//! normal HCI.
//!
//! Reference: Linux `drivers/bluetooth/btrtl.c` and
//! `drivers/bluetooth/btrtl.h` (GPL-2.0-or-later), consulted under
//! NARF's GPL-2.0-or-later licensing, plus the in-tree quirk table
//! (`bluetooth/src/btusb_quirks.rs`, which routes every Linux
//! `BTUSB_REALTEK` USB ID and all of vendor 0x0bda here).
//!
//! Wire sequence (`btrtl_initialize` + `btrtl_download_firmware`):
//! 0. Identify the chip from what it reports, not from its USB
//!    product id: read the `RTL_CHIP_SUBVER` register (0xFC61 with
//!    `{0x10, 0x38, 0x04, 0x28, 0x80}`); an 8822B-family subversion
//!    whose `RTL_CHIP_REV` register reads 0x000E is an 8822E.
//!    Otherwise HCI Read Local Version's lmp subversion, HCI
//!    revision and HCI version select the row of [`IC_TABLE`]. With
//!    no match, the drop-firmware command 0xFC66 is sent (not
//!    awaited), and after 200 ms the chip is identified once more.
//!    A chip that still matches nothing is unknown or already
//!    patched: setup ends successfully without a download, as
//!    Linux's "assuming no firmware upload needed".
//! 1. Read ROM version, HCI vendor opcode 0xFC6D, no parameters,
//!    for every chip but the 8723A (taken as zero). The Command
//!    Complete return parameters are `[status, version]`.
//! 2. Read the security key id, HCI vendor opcode 0xFC61 with the
//!    `RTL_SEC_PROJ` register command `{0x10, 0xA4, 0xAD, 0x00,
//!    0xB0}`. The return parameters are `[status, key_id_lo,
//!    key_id_hi]`; the key id is the low byte.
//! 3. Load the row's firmware file (8852C tries `_v2` first). The
//!    8723A downloads that raw image, which must not carry the
//!    epatch signature. Every other chip parses the file (v1 or
//!    v2, by signature), selects the patch for this ROM (see
//!    below) and verifies the file's project id against the row's
//!    lmp subversion. When the key id is zero and a config file is
//!    provisioned, its bytes are appended verbatim to the patch; a
//!    missing config fails the chips Linux marks `config_needed`
//!    (8723D, 8822B).
//! 4. Download the buffer with opcode 0xFC20 in `RTL_FRAG_LEN`
//!    (252) byte fragments; see [`fragment_index`] for the index
//!    scheme. After the download, pending vendor events are drained
//!    so the generic bring-up sees a clean event stream.
//!
//! Firmware file format v1, signature `"Realtech"` (`btrtl.h`
//! `rtl_epatch_header`): header `[signature[8], fw_version LE32,
//! num_patches LE16]`, then a metadata section of `num_patches`
//! chip ids (LE16 each), patch lengths (LE16 each) and patch
//! offsets (LE32 each). The patch whose chip id equals
//! `rom_version + 1` is selected; the download buffer is the patch
//! bytes minus their last 4 bytes, followed by the header's
//! `fw_version` (4 bytes LE).
//!
//! Firmware file format v2, signature `"RTBTCore"` (`btrtl.h`
//! `rtl_epatch_header_v2`): header `[signature[8], fw_version[8],
//! num_sections LE32]`, then sections `[opcode LE32, len LE32,
//! data]`; each section's data starts with `[num_subsecs LE16,
//! reserved LE16]` followed by subsections `[eco, prio, cb[2],
//! len LE32, data]`. Subsections whose `eco` equals
//! `rom_version + 1` are kept, ordered by ascending `prio`
//! (inserted before the first kept subsection with `prio` greater
//! than or equal to the new one, exactly as Linux's
//! `btrtl_insert_ordered_subsec`), and concatenated in that order.
//! Security-header sections (opcode 0x03) are ignored entirely
//! when the chip key id is zero, and otherwise keep only
//! subsections whose key-id byte (offset 2, where the common
//! subsection layout has `cb[2]`) equals the chip key id. Unknown
//! section opcodes are skipped. Sections are parsed within
//! `fw_len - 7` bytes ("cut the tail").
//!
//! Both formats carry a vendor extension trailer: the last 4 bytes
//! must be `{0x51, 0x04, 0xFD, 0x77}`, and walking backward from
//! there over `[payload..., data, length, opcode]` instructions
//! must find a project-id instruction (`opcode == 0`,
//! `length == 1`); opcode 0xFF ends the walk without a project id
//! and a zero length is corrupt. The project id maps to an lmp
//! subversion through [`project_lmp_subver`] (the
//! `project_id_to_lmp_subver` table); it must equal the chip
//! family's expected value or the file is rejected.
//!
//! Deliberate strictness deltas vs Linux, all fail-closed:
//! - The fragment response's echoed index is verified (low 7
//!   bits); Linux checks only the response length.
//! - A truncated v2 section or subsection fails the parse; Linux
//!   keeps the partial patch set and downloads it.
//! - A trailing partial record in a section is impossible by
//!   construction: subsections are consumed exactly
//!   `num_subsecs` times, and leftover section bytes are ignored,
//!   as in Linux.
//!
//! The pure helpers (`parse_realtek_firmware`, `fragment_index`,
//! `fragment_plan`, `project_lmp_subver`) carry the conversation
//! fixtures; the async glue is a thin loop over them.

use alloc::format;
use alloc::vec::Vec;

use narf_bluetooth::opcode as op;

use crate::btusb::{self, BtUsbError};
use crate::xhci::Xhci;

/// HCI vendor opcode: read ROM version, no parameters.
const OP_READ_ROM_VERSION: u16 = 0xFC6D;
/// HCI vendor opcode: download firmware fragment.
const OP_DOWNLOAD: u16 = 0xFC20;
/// HCI vendor opcode: read a vendor register.
const OP_READ_REG: u16 = 0xFC61;
/// HCI vendor opcode: drop any running patch (sent without
/// waiting for a completion, as Linux does).
const OP_DROP_FIRMWARE: u16 = 0xFC66;
/// Delay after the drop before asking the chip again.
const DROP_FIRMWARE_DELAY_MS: u64 = 200;
/// Register command selecting the security-project register.
const SEC_PROJ_CMD: [u8; 5] = [0x10, 0xA4, 0xAD, 0x00, 0xB0];
/// Register command selecting the chip-subversion register
/// (`RTL_CHIP_SUBVER`).
const CHIP_SUBVER_CMD: [u8; 5] = [0x10, 0x38, 0x04, 0x28, 0x80];
/// Register command selecting the chip-revision register
/// (`RTL_CHIP_REV`).
const CHIP_REV_CMD: [u8; 5] = [0x10, 0x3A, 0x04, 0x28, 0x80];
/// Max data bytes per 0xFC20 fragment (`RTL_FRAG_LEN`).
const FRAG_LEN: usize = 252;
/// Highest fragment index value. The counter runs 0..=0x7F,
/// then wraps to 1: the 0x80 bit of the index byte is the
/// data-end flag, so the counter field is 7 bits wide and 0x7F
/// is a real, sent index, not a skipped one.
const FRAG_INDEX_MAX: u8 = 0x7F;
/// Bit marking the last fragment in its index byte.
const FRAG_INDEX_LAST: u8 = 0x80;

/// v1 firmware signature (`RTL_EPATCH_SIGNATURE`).
const SIG_V1: &[u8; 8] = b"Realtech";
/// v2 firmware signature (`RTL_EPATCH_SIGNATURE_V2`).
const SIG_V2: &[u8; 8] = b"RTBTCore";
/// Vendor extension signature at the last 4 bytes of the file.
const EXT_SIG: [u8; 4] = [0x51, 0x04, 0xFD, 0x77];
/// v1 header size: signature[8] + fw_version[4] + num_patches[2].
const V1_HEADER_SIZE: usize = 14;
/// v2 header size: signature[8] + fw_version[8] + num_sections[4].
const V2_HEADER_SIZE: usize = 20;
/// Backward extension walk never runs into the header region:
/// the walk guard is the v1 header size plus one instruction's
/// three header bytes, exactly as in Linux.
const EXT_WALK_GUARD: usize = V1_HEADER_SIZE + 3;
/// Bytes cut from the tail when bounding v2 section parsing.
const V2_TAIL_CUT: usize = 7;
/// v2 section data header: num_subsecs LE16 + reserved LE16.
const V2_SECTION_HDR_SIZE: usize = 4;
/// v2 subsection fixed part: eco + prio + cb[2] + len LE32.
const V2_SUBSEC_HDR_SIZE: usize = 8;
/// v2 section opcode: patch snippets.
const SEC_OP_SNIPPETS: u32 = 0x01;
/// v2 section opcode: dummy header.
const SEC_OP_DUMMY_HEADER: u32 = 0x02;
/// v2 section opcode: security header.
const SEC_OP_SECURITY_HEADER: u32 = 0x03;
/// Extension instruction opcode: end of the instruction list.
const EXT_OP_EOF: u8 = 0xFF;
/// Extension instruction opcode: project id.
const EXT_OP_PROJECT_ID: u8 = 0x00;

/// Registry prefix for Realtek firmware names.
const RTL_PREFIX: &str = "rtl_bt";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RtlError {
    /// A vendor command failed at the HCI layer.
    Transport(BtUsbError),
    /// No provisioned firmware file for this controller.
    FirmwareUnavailable,
    /// The chip needs a config file and none is provisioned.
    ConfigUnavailable,
    /// The firmware file failed structural validation.
    FirmwareInvalid,
    /// The firmware file is for a different chip family than the
    /// controller reports.
    ProjectMismatch,
    /// No patch in the file matches this controller's ROM version.
    NoPatchForRomVersion,
    /// The download buffer is empty after selection.
    EmptyDownload,
    /// A fragment response did not echo the sent fragment index.
    FragmentMismatch,
}

impl From<BtUsbError> for RtlError {
    fn from(e: BtUsbError) -> Self {
        RtlError::Transport(e)
    }
}

/// One USB row of Linux's `btrtl.c` `ic_id_table`: the chip a
/// controller is, keyed by what it reports in Read Local Version
/// (`IC_INFO(lmp_subver, hci_rev, hci_ver, HCI_USB)`), and the
/// files its setup needs. The UART rows (8723BS, 8723CS, 8723DS,
/// 8821CS, 8761B UART, 8822CS, 8852BS) are left out: btusb only
/// serves USB parts, so none of them can match here, and the
/// 8723CS chip-type rows that need `rtl_read_chip_type` are
/// UART-only.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IcInfo {
    /// ROM lmp subversion (`RTL_ROM_LMP_*`). The firmware file's
    /// project id must map to the same value.
    pub(crate) lmp_subver: u16,
    pub(crate) hci_rev: u16,
    /// `None` matches any HCI version, as Linux's `hci_ver == 0`
    /// wildcard (8761CU).
    pub(crate) hci_ver: Option<u8>,
    /// Whether the chip answers Read ROM Version (0xFC6D). Only
    /// the 8723A does not; its ROM version is taken as zero.
    pub(crate) has_rom_version: bool,
    /// Firmware file names to try, in order. 8852C tries the
    /// `_v2` file first (`btrtl_initialize`).
    pub(crate) fw_names: &'static [&'static str],
    pub(crate) cfg_name: Option<&'static str>,
    /// A missing config file fails setup (`config_needed`).
    pub(crate) config_needed: bool,
}

/// `RTL_ROM_LMP_8723A`: the legacy chip whose firmware is a raw
/// image downloaded whole (`btrtl_setup_rtl8723a`).
pub(crate) const LMP_8723A: u16 = 0x1200;
/// `RTL_ROM_LMP_8822B`: the subversion whose chip-revision
/// register distinguishes the 8822E.
const LMP_8822B: u16 = 0x8822;
/// `RTL_ROM_LMP_8852A`: with HCI revision 0x000C this is the
/// 8852C, which tries the `_v2` firmware file first.
const LMP_8852A: u16 = 0x8852;
/// Chip revision the `RTL_CHIP_REV` register reports for an
/// 8822E; Linux then matches with HCI version 0x0C without
/// issuing Read Local Version.
const REV_8822E: u16 = 0x000E;
/// HCI version Linux assumes for an 8822E.
const HCI_VER_8822E: u8 = 0x0C;

/// The USB rows of `ic_id_table`, in table order (first match
/// wins, as in `btrtl_match_ic`). Names match the files Linux
/// loads from `rtl_bt/`, and
/// [`narf_bluetooth::btusb_quirks::firmware_paths`]
/// lists every one of them.
pub(crate) const IC_TABLE: &[IcInfo] = &[
    // 8723A
    IcInfo {
        lmp_subver: LMP_8723A,
        hci_rev: 0xb,
        hci_ver: Some(0x6),
        has_rom_version: false,
        fw_names: &["rtl8723a_fw.bin"],
        cfg_name: None,
        config_needed: false,
    },
    // 8723B
    IcInfo {
        lmp_subver: 0x8723,
        hci_rev: 0xb,
        hci_ver: Some(0x6),
        has_rom_version: true,
        fw_names: &["rtl8723b_fw.bin"],
        cfg_name: Some("rtl8723b_config.bin"),
        config_needed: false,
    },
    // 8723D
    IcInfo {
        lmp_subver: 0x8723,
        hci_rev: 0xd,
        hci_ver: Some(0x8),
        has_rom_version: true,
        fw_names: &["rtl8723d_fw.bin"],
        cfg_name: Some("rtl8723d_config.bin"),
        config_needed: true,
    },
    // 8821A
    IcInfo {
        lmp_subver: 0x8821,
        hci_rev: 0xa,
        hci_ver: Some(0x6),
        has_rom_version: true,
        fw_names: &["rtl8821a_fw.bin"],
        cfg_name: Some("rtl8821a_config.bin"),
        config_needed: false,
    },
    // 8821C
    IcInfo {
        lmp_subver: 0x8821,
        hci_rev: 0xc,
        hci_ver: Some(0x8),
        has_rom_version: true,
        fw_names: &["rtl8821c_fw.bin"],
        cfg_name: Some("rtl8821c_config.bin"),
        config_needed: false,
    },
    // 8761A
    IcInfo {
        lmp_subver: 0x8761,
        hci_rev: 0xa,
        hci_ver: Some(0x6),
        has_rom_version: true,
        fw_names: &["rtl8761a_fw.bin"],
        cfg_name: Some("rtl8761a_config.bin"),
        config_needed: false,
    },
    // 8761BU
    IcInfo {
        lmp_subver: 0x8761,
        hci_rev: 0xb,
        hci_ver: Some(0xa),
        has_rom_version: true,
        fw_names: &["rtl8761bu_fw.bin"],
        cfg_name: Some("rtl8761bu_config.bin"),
        config_needed: false,
    },
    // 8761CU
    IcInfo {
        lmp_subver: 0x8761,
        hci_rev: 0x0e,
        hci_ver: None,
        has_rom_version: true,
        fw_names: &["rtl8761cu_fw.bin"],
        cfg_name: Some("rtl8761cu_config.bin"),
        config_needed: false,
    },
    // 8822C with USB interface
    IcInfo {
        lmp_subver: LMP_8822B,
        hci_rev: 0xc,
        hci_ver: Some(0xa),
        has_rom_version: true,
        fw_names: &["rtl8822cu_fw.bin"],
        cfg_name: Some("rtl8822cu_config.bin"),
        config_needed: false,
    },
    // 8822B
    IcInfo {
        lmp_subver: LMP_8822B,
        hci_rev: 0xb,
        hci_ver: Some(0x7),
        has_rom_version: true,
        fw_names: &["rtl8822b_fw.bin"],
        cfg_name: Some("rtl8822b_config.bin"),
        config_needed: true,
    },
    // 8852A
    IcInfo {
        lmp_subver: LMP_8852A,
        hci_rev: 0xa,
        hci_ver: Some(0xb),
        has_rom_version: true,
        fw_names: &["rtl8852au_fw.bin"],
        cfg_name: Some("rtl8852au_config.bin"),
        config_needed: false,
    },
    // 8852B
    IcInfo {
        lmp_subver: LMP_8852A,
        hci_rev: 0xb,
        hci_ver: Some(0xb),
        has_rom_version: true,
        fw_names: &["rtl8852bu_fw.bin"],
        cfg_name: Some("rtl8852bu_config.bin"),
        config_needed: false,
    },
    // 8852C
    IcInfo {
        lmp_subver: LMP_8852A,
        hci_rev: 0xc,
        hci_ver: Some(0xc),
        has_rom_version: true,
        fw_names: &["rtl8852cu_fw_v2.bin", "rtl8852cu_fw.bin"],
        cfg_name: Some("rtl8852cu_config.bin"),
        config_needed: false,
    },
    // 8851B
    IcInfo {
        lmp_subver: 0x8851,
        hci_rev: 0xb,
        hci_ver: Some(0xc),
        has_rom_version: true,
        fw_names: &["rtl8851bu_fw.bin"],
        cfg_name: Some("rtl8851bu_config.bin"),
        config_needed: false,
    },
    // 8922A
    IcInfo {
        lmp_subver: 0x8922,
        hci_rev: 0xa,
        hci_ver: Some(0xc),
        has_rom_version: true,
        fw_names: &["rtl8922au_fw.bin"],
        cfg_name: Some("rtl8922au_config.bin"),
        config_needed: false,
    },
    // 8852BT/8852BE-VT
    IcInfo {
        lmp_subver: LMP_8852A,
        hci_rev: 0x87,
        hci_ver: Some(0xc),
        has_rom_version: true,
        fw_names: &["rtl8852btu_fw.bin"],
        cfg_name: Some("rtl8852btu_config.bin"),
        config_needed: false,
    },
];

/// Find the chip a controller is from its Read Local Version
/// report (`btrtl_match_ic` for `HCI_USB`). `None` is a chip
/// Linux does not know, or one already running patched firmware,
/// whose subversion no longer reads as the ROM value.
pub(crate) fn match_ic(lmp_subver: u16, hci_rev: u16, hci_ver: u8) -> Option<&'static IcInfo> {
    IC_TABLE.iter().find(|ic| {
        ic.lmp_subver == lmp_subver
            && ic.hci_rev == hci_rev
            && ic.hci_ver.is_none_or(|ver| ver == hci_ver)
    })
}

/// Map a firmware project id to its lmp subversion
/// (`project_id_to_lmp_subver`).
fn project_lmp_subver(project_id: u8) -> Option<u16> {
    Some(match project_id {
        0 => 0x8723,
        1 => 0x8723,
        2 => 0x8821,
        3 => 0x8761,
        7 => 0x8703,
        8 => 0x8822,
        9 => 0x8723,
        10 => 0x8821,
        13 => 0x8822,
        14 => 0x8761,
        18 => 0x8852,
        20 => 0x8852,
        25 => 0x8852,
        36 => 0x8851,
        44 => 0x8922,
        47 => 0x8852,
        51 => 0x8761,
        _ => return None,
    })
}

/// Fragment index for the `pos`-th fragment (0-based), mirroring
/// Linux's counter (`btrtl.c` `rtl_download_firmware`: `index =
/// j++`, then `if (index == 0x7f) j = 1`). The counter runs
/// 0..=0x7F — 0x7F IS sent — then wraps to 1, repeating with
/// period 127 (values 1..=0x7F) after the first 128 fragments.
fn fragment_index(pos: usize) -> u8 {
    if pos <= FRAG_INDEX_MAX as usize {
        pos as u8
    } else {
        ((pos - FRAG_INDEX_MAX as usize - 1) % FRAG_INDEX_MAX as usize + 1) as u8
    }
}

/// Plan the fragment download of `len` bytes: one `(index,
/// offset, chunk_len)` triple per fragment. There is always a
/// final fragment; when `len` is a multiple of [`FRAG_LEN`] the
/// final fragment carries zero data bytes, exactly as Linux's
/// `fw_len / RTL_FRAG_LEN + 1` count.
fn fragment_plan(len: usize) -> Vec<(u8, usize, usize)> {
    let count = len / FRAG_LEN + 1;
    let mut plan = Vec::with_capacity(count);
    for pos in 0..count {
        let offset = pos * FRAG_LEN;
        let chunk_len = len.saturating_sub(offset).min(FRAG_LEN);
        let mut index = fragment_index(pos);
        if pos + 1 == count {
            index |= FRAG_INDEX_LAST;
        }
        plan.push((index, offset, chunk_len));
    }
    plan
}

/// Find the project id in a firmware file's extension trailer by
/// walking backward from the last 4 bytes (the extension
/// signature, already verified by the caller). Returns `None`
/// when the walk hits the end marker or the header guard without
/// finding a project-id instruction.
fn find_project_id(fw: &[u8]) -> Option<u8> {
    let mut p = fw.len().checked_sub(EXT_SIG.len())?;
    while p >= EXT_WALK_GUARD {
        let opcode = *fw.get(p - 1)?;
        let length = *fw.get(p - 2)?;
        let data = *fw.get(p - 3)?;
        p -= 3;
        if opcode == EXT_OP_EOF {
            return None;
        }
        if length == 0 {
            return None;
        }
        if opcode == EXT_OP_PROJECT_ID && length == 1 {
            return Some(data);
        }
        p = p.checked_sub(length as usize)?;
    }
    None
}

/// Parse a v1 (`"Realtech"`) firmware file and select the patch
/// for `rom_version`. The download buffer is the patch bytes
/// minus their last 4 bytes, followed by the header's fw_version.
fn parse_v1(fw: &[u8], rom_version: u8) -> Result<Vec<u8>, RtlError> {
    let num_patches = u16::from_le_bytes([fw[12], fw[13]]) as usize;
    let meta_end = V1_HEADER_SIZE
        .checked_add(
            num_patches
                .checked_mul(8)
                .ok_or(RtlError::FirmwareInvalid)?,
        )
        .ok_or(RtlError::FirmwareInvalid)?;
    if fw.len() < meta_end {
        return Err(RtlError::FirmwareInvalid);
    }
    let target = rom_version as u16 + 1;
    let mut selected: Option<(usize, usize)> = None;
    for i in 0..num_patches {
        let chip_base = V1_HEADER_SIZE + i * 2;
        let len_base = V1_HEADER_SIZE + num_patches * 2 + i * 2;
        let off_base = V1_HEADER_SIZE + num_patches * 4 + i * 4;
        let chip_id = u16::from_le_bytes([fw[chip_base], fw[chip_base + 1]]);
        if chip_id != target {
            continue;
        }
        let patch_len = u16::from_le_bytes([fw[len_base], fw[len_base + 1]]) as usize;
        let patch_off = u32::from_le_bytes([
            fw[off_base],
            fw[off_base + 1],
            fw[off_base + 2],
            fw[off_base + 3],
        ]) as usize;
        selected = Some((patch_off, patch_len));
        break;
    }
    let (patch_off, patch_len) = selected.ok_or(RtlError::NoPatchForRomVersion)?;
    if patch_len < 4 {
        return Err(RtlError::FirmwareInvalid);
    }
    let patch_end = patch_off
        .checked_add(patch_len)
        .ok_or(RtlError::FirmwareInvalid)?;
    if patch_end > fw.len() {
        return Err(RtlError::FirmwareInvalid);
    }
    let mut buf = Vec::with_capacity(patch_len);
    buf.extend_from_slice(&fw[patch_off..patch_end - 4]);
    buf.extend_from_slice(&fw[8..12]);
    Ok(buf)
}

/// Parse one v2 section's subsections, keeping those whose `eco`
/// equals `rom_version + 1` (and, for security-header sections,
/// whose key-id byte equals `key_id`). Kept subsections are
/// inserted into `kept` ordered by ascending `prio`, before the
/// first kept subsection with `prio` greater than or equal to
/// the new one.
fn parse_v2_section(
    opcode: u32,
    data: &[u8],
    rom_version: u8,
    key_id: u8,
    kept: &mut Vec<(u8, Vec<u8>)>,
) -> Result<(), RtlError> {
    if data.len() < V2_SECTION_HDR_SIZE {
        return Err(RtlError::FirmwareInvalid);
    }
    let num_subsecs = u16::from_le_bytes([data[0], data[1]]) as usize;
    let mut pos = V2_SECTION_HDR_SIZE;
    let target = rom_version as u16 + 1;
    for _ in 0..num_subsecs {
        let hdr = data
            .get(pos..pos + V2_SUBSEC_HDR_SIZE)
            .ok_or(RtlError::FirmwareInvalid)?;
        let eco = hdr[0];
        let prio = hdr[1];
        let sub_key_id = hdr[2];
        let sub_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        pos += V2_SUBSEC_HDR_SIZE;
        let body = data
            .get(pos..pos + sub_len)
            .ok_or(RtlError::FirmwareInvalid)?;
        pos += sub_len;
        if eco as u16 != target {
            continue;
        }
        if opcode == SEC_OP_SECURITY_HEADER && sub_key_id != key_id {
            continue;
        }
        let insert_at = kept
            .iter()
            .position(|(p, _)| *p >= prio)
            .unwrap_or(kept.len());
        kept.insert(insert_at, (prio, body.to_vec()));
    }
    Ok(())
}

/// Parse a v2 (`"RTBTCore"`) firmware file and concatenate the
/// kept subsections in prio order.
fn parse_v2(fw: &[u8], rom_version: u8, key_id: u8) -> Result<Vec<u8>, RtlError> {
    let bound = fw
        .len()
        .checked_sub(V2_TAIL_CUT)
        .ok_or(RtlError::FirmwareInvalid)?;
    if bound < V2_HEADER_SIZE {
        return Err(RtlError::FirmwareInvalid);
    }
    let num_sections = u32::from_le_bytes([fw[16], fw[17], fw[18], fw[19]]) as usize;
    let mut pos = V2_HEADER_SIZE;
    let mut kept: Vec<(u8, Vec<u8>)> = Vec::new();
    for _ in 0..num_sections {
        let hdr = fw.get(pos..pos + 8).ok_or(RtlError::FirmwareInvalid)?;
        let opcode = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let sec_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        pos += 8;
        if pos > bound || sec_len > bound - pos {
            return Err(RtlError::FirmwareInvalid);
        }
        let data = &fw[pos..pos + sec_len];
        pos += sec_len;
        match opcode {
            SEC_OP_SNIPPETS | SEC_OP_DUMMY_HEADER => {
                parse_v2_section(opcode, data, rom_version, key_id, &mut kept)?;
            }
            SEC_OP_SECURITY_HEADER => {
                // A zero chip key id ignores all security headers.
                if key_id != 0 {
                    parse_v2_section(opcode, data, rom_version, key_id, &mut kept)?;
                }
            }
            _ => {}
        }
    }
    if kept.is_empty() {
        return Err(RtlError::NoPatchForRomVersion);
    }
    let total: usize = kept.iter().map(|(_, b)| b.len()).sum();
    if total == 0 {
        return Err(RtlError::EmptyDownload);
    }
    let mut buf = Vec::with_capacity(total);
    for (_, body) in kept {
        buf.extend_from_slice(&body);
    }
    Ok(buf)
}

/// Parse a Realtek firmware file (v1 or v2, by signature) and
/// return the download buffer for `rom_version`, verifying the
/// file's project id against `expected_lmp`.
fn parse_realtek_firmware(
    fw: &[u8],
    rom_version: u8,
    key_id: u8,
    expected_lmp: u16,
) -> Result<Vec<u8>, RtlError> {
    if fw.len() <= 8 {
        return Err(RtlError::FirmwareInvalid);
    }
    let is_v1 = fw.starts_with(SIG_V1);
    let is_v2 = fw.starts_with(SIG_V2);
    if !is_v1 && !is_v2 {
        return Err(RtlError::FirmwareInvalid);
    }
    let min_size = if is_v1 {
        V1_HEADER_SIZE + EXT_SIG.len() + 3
    } else {
        V2_HEADER_SIZE + EXT_SIG.len() + 3
    };
    if fw.len() < min_size {
        return Err(RtlError::FirmwareInvalid);
    }
    if fw[fw.len() - EXT_SIG.len()..] != EXT_SIG {
        return Err(RtlError::FirmwareInvalid);
    }
    let project_id = find_project_id(fw).ok_or(RtlError::FirmwareInvalid)?;
    let lmp = project_lmp_subver(project_id).ok_or(RtlError::FirmwareInvalid)?;
    if lmp != expected_lmp {
        return Err(RtlError::ProjectMismatch);
    }
    if is_v1 {
        parse_v1(fw, rom_version)
    } else {
        parse_v2(fw, rom_version, key_id)
    }
}

/// Read the controller's ROM version (0xFC6D). The return
/// parameters are `[status, version]`; the helper already
/// enforces a zero status.
async fn read_rom_version(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
) -> Result<u8, RtlError> {
    let ret = btusb::send_command_and_await_complete(
        xhci,
        slot_id,
        interface,
        event_dci,
        OP_READ_ROM_VERSION,
        &[],
    )
    .await?;
    if ret.len() != 2 {
        return Err(RtlError::Transport(BtUsbError::ShortReturnParams));
    }
    Ok(ret[1])
}

/// Read a 16-bit vendor register (0xFC61 + a register command,
/// `btrtl_vendor_read_reg16`). The return parameters are
/// `[status, lo, hi]`; the helper already enforces a zero status.
async fn read_reg16(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
    reg_cmd: &[u8; 5],
) -> Result<[u8; 2], RtlError> {
    let ret = btusb::send_command_and_await_complete(
        xhci,
        slot_id,
        interface,
        event_dci,
        OP_READ_REG,
        reg_cmd,
    )
    .await?;
    if ret.len() != 3 {
        return Err(RtlError::Transport(BtUsbError::ShortReturnParams));
    }
    Ok([ret[1], ret[2]])
}

/// The chip's Read Local Version report: `(hci_ver, hci_rev,
/// lmp_subver)`.
async fn read_local_version(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
) -> Result<(u8, u16, u16), RtlError> {
    let ret = btusb::send_command_and_await_complete(
        xhci,
        slot_id,
        interface,
        event_dci,
        op::HCI_READ_LOCAL_VERSION,
        &[],
    )
    .await?;
    let info = btusb::controller_info_from_version_return(&ret)?;
    Ok((info.hci_version, info.hci_revision, info.lmp_subversion))
}

/// Identify the chip as `btrtl_initialize` does. Reads the
/// chip-subversion register first: an 8822B-family chip whose
/// revision register reads 0x000E is an 8822E, matched without
/// Read Local Version. Otherwise Read Local Version decides. When
/// nothing matches on the first pass, the controller is told to
/// drop any running patch (0xFC66, not acknowledged) and is asked
/// again once, so a controller left patched by a previous boot is
/// recognised by its ROM version.
async fn identify_chip(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
) -> Result<Identified, RtlError> {
    let mut dropped = false;
    loop {
        let subver = u16::from_le_bytes(
            read_reg16(xhci, slot_id, interface, event_dci, &CHIP_SUBVER_CMD).await?,
        );
        let mut found = None;
        if subver == LMP_8822B {
            let rev = u16::from_le_bytes(
                read_reg16(xhci, slot_id, interface, event_dci, &CHIP_REV_CMD).await?,
            );
            if rev == REV_8822E {
                found = Some(Identified {
                    ic: match_ic(subver, rev, HCI_VER_8822E),
                    hci_ver: HCI_VER_8822E,
                    hci_rev: rev,
                    lmp_subver: subver,
                });
            }
        }
        let found = match found {
            Some(found) => found,
            None => {
                let (hci_ver, hci_rev, lmp_subver) =
                    read_local_version(xhci, slot_id, interface, event_dci).await?;
                Identified {
                    ic: match_ic(lmp_subver, hci_rev, hci_ver),
                    hci_ver,
                    hci_rev,
                    lmp_subver,
                }
            }
        };
        if found.ic.is_some() || dropped {
            return Ok(found);
        }
        dropped = true;
        btusb::send_command(xhci, slot_id, interface, OP_DROP_FIRMWARE, &[]).await?;
        cooperative_delay_ms(DROP_FIRMWARE_DELAY_MS).await;
        // The drop may or may not answer; discard whatever it
        // queued so the next command sees its own completion.
        btusb::drain_pending_events(xhci, slot_id, event_dci, 100).await;
    }
}

/// What [`identify_chip`] found.
#[derive(Copy, Clone, Debug)]
struct Identified {
    ic: Option<&'static IcInfo>,
    hci_ver: u8,
    hci_rev: u16,
    lmp_subver: u16,
}

/// Cooperative delay: yield until the deadline, as the other
/// vendor loaders do.
async fn cooperative_delay_ms(ms: u64) {
    let deadline = narf_time::Deadline::after_ms(ms);
    while !deadline.expired() {
        narf_scheduler::yield_now().await;
    }
}

/// Load the first of `names` the firmware registry provides.
fn load_first(names: &[&'static str]) -> Option<(&'static str, Vec<u8>)> {
    names.iter().find_map(|name| {
        let cap = btusb::firmware_cap(&format!("{RTL_PREFIX}/{name}"))?;
        let view = narf_firmware::view_of(&cap).ok()?;
        Some((*name, view.bytes.to_vec()))
    })
}

/// Build the download buffer for `ic` from the firmware and
/// config bytes (`btrtl_download_firmware`). The 8723A downloads
/// its raw image, which must not carry the epatch signature; every
/// other chip goes through [`parse_realtek_firmware`] with the
/// config bytes appended.
pub(crate) fn build_download(
    ic: &IcInfo,
    fw: &[u8],
    cfg: Option<&[u8]>,
    rom_version: u8,
    key_id: u8,
) -> Result<Vec<u8>, RtlError> {
    if ic.lmp_subver == LMP_8723A {
        if fw.len() < 8 || fw.starts_with(SIG_V1) {
            return Err(RtlError::FirmwareInvalid);
        }
        return Ok(fw.to_vec());
    }
    let mut buffer = parse_realtek_firmware(fw, rom_version, key_id, ic.lmp_subver)?;
    if let Some(cfg) = cfg {
        buffer.extend_from_slice(cfg);
    }
    Ok(buffer)
}

/// Download `buffer` with 0xFC20 fragments, verifying each
/// fragment response echoes the sent index's low 7 bits.
async fn download_firmware(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
    buffer: &[u8],
) -> Result<(), RtlError> {
    for (index, offset, chunk_len) in fragment_plan(buffer.len()) {
        let mut params = Vec::with_capacity(1 + chunk_len);
        params.push(index);
        params.extend_from_slice(&buffer[offset..offset + chunk_len]);
        let ret = btusb::send_command_and_await_complete(
            xhci,
            slot_id,
            interface,
            event_dci,
            OP_DOWNLOAD,
            &params,
        )
        .await?;
        if ret.len() != 2 || ret[1] & 0x7F != index & 0x7F {
            return Err(RtlError::FragmentMismatch);
        }
    }
    Ok(())
}

/// What [`setup_realtek`] did, for the bind log.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RtlSetup {
    /// The named firmware file was downloaded.
    Patched { firmware: &'static str },
    /// The chip is not one Linux knows, or already runs patched
    /// firmware: Linux assumes no upload is needed and so does
    /// NARF.
    NoUploadNeeded {
        hci_ver: u8,
        hci_rev: u16,
        lmp_subver: u16,
    },
}

/// Run the Realtek firmware setup for a just-configured USB
/// Bluetooth controller. On success the controller is running
/// patched firmware (or needs none) and the generic bring-up may
/// proceed.
pub(crate) async fn setup_realtek(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
) -> Result<RtlSetup, RtlError> {
    let found = identify_chip(xhci, slot_id, interface, event_dci).await?;
    let Some(ic) = found.ic else {
        return Ok(RtlSetup::NoUploadNeeded {
            hci_ver: found.hci_ver,
            hci_rev: found.hci_rev,
            lmp_subver: found.lmp_subver,
        });
    };
    let rom_version = if ic.has_rom_version {
        read_rom_version(xhci, slot_id, interface, event_dci).await?
    } else {
        0
    };
    let key_id = read_reg16(xhci, slot_id, interface, event_dci, &SEC_PROJ_CMD).await?[0];
    let (fw_name, fw) = load_first(ic.fw_names).ok_or(RtlError::FirmwareUnavailable)?;
    // Config bytes are appended only when the chip key id is
    // zero: a nonzero key id means security headers carry the
    // configuration instead. An empty or missing config fails
    // only the chips Linux marks `config_needed`.
    let cfg = match ic.cfg_name {
        Some(name) if key_id == 0 => load_first(&[name]).map(|(_, bytes)| bytes),
        _ => None,
    }
    .filter(|bytes| !bytes.is_empty());
    if ic.config_needed && key_id == 0 && cfg.is_none() {
        return Err(RtlError::ConfigUnavailable);
    }
    let buffer = build_download(ic, &fw, cfg.as_deref(), rom_version, key_id)?;
    if buffer.is_empty() {
        return Err(RtlError::EmptyDownload);
    }
    download_firmware(xhci, slot_id, interface, event_dci, &buffer).await?;
    btusb::drain_pending_events(xhci, slot_id, event_dci, 500).await;
    Ok(RtlSetup::Patched { firmware: fw_name })
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// Build a synthetic v1 file: two patches, chip ids 0x0005
    /// and 0x0007, then an extension trailer carrying project id
    /// 14 (8761B, lmp 0x8761) and the extension signature.
    fn synthetic_v1() -> Vec<u8> {
        let mut fw = Vec::new();
        fw.extend_from_slice(SIG_V1);
        fw.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        fw.extend_from_slice(&2u16.to_le_bytes());
        // Chip ids.
        fw.extend_from_slice(&0x0005u16.to_le_bytes());
        fw.extend_from_slice(&0x0007u16.to_le_bytes());
        // Patch lengths.
        fw.extend_from_slice(&8u16.to_le_bytes());
        fw.extend_from_slice(&10u16.to_le_bytes());
        // Patch offsets (after the 14 + 16 metadata bytes).
        fw.extend_from_slice(&30u32.to_le_bytes());
        fw.extend_from_slice(&38u32.to_le_bytes());
        // Patch 0: 8 bytes; patch 1: 10 bytes.
        fw.extend_from_slice(b"PATCH000");
        fw.extend_from_slice(b"PATCH10001");
        // Extension trailer: one project-id instruction, forward
        // layout [payload, data, length, opcode] = [0x00, 14, 1,
        // 0x00], then the extension signature.
        fw.extend_from_slice(&[0x00, 14, 1, 0x00]);
        fw.extend_from_slice(&EXT_SIG);
        fw
    }

    #[test]
    fn v1_selects_patch_by_rom_version_plus_one() {
        let fw = synthetic_v1();
        // ROM version 0x0006 selects chip id 0x0007 (patch 1).
        let buf = parse_realtek_firmware(&fw, 0x06, 0, 0x8761).unwrap();
        // Patch bytes minus their last 4, then fw_version LE.
        let mut expected = b"PATCH1".to_vec();
        expected.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        assert_eq!(buf, expected);
    }

    #[test]
    fn v1_rejects_unmatched_rom_version() {
        let fw = synthetic_v1();
        assert_eq!(
            parse_realtek_firmware(&fw, 0x09, 0, 0x8761),
            Err(RtlError::NoPatchForRomVersion)
        );
    }

    #[test]
    fn v1_rejects_project_mismatch() {
        let fw = synthetic_v1();
        // Project 14 maps to lmp 0x8761, not 0x8852.
        assert_eq!(
            parse_realtek_firmware(&fw, 0x06, 0, 0x8852),
            Err(RtlError::ProjectMismatch)
        );
    }

    #[test]
    fn v1_rejects_bad_extension_signature() {
        let mut fw = synthetic_v1();
        let n = fw.len();
        fw[n - 1] = 0x00;
        assert_eq!(
            parse_realtek_firmware(&fw, 0x06, 0, 0x8761),
            Err(RtlError::FirmwareInvalid)
        );
    }

    #[test]
    fn fragment_plan_counts_and_wraps() {
        // 504 bytes = 2 full fragments + the mandatory empty
        // final fragment. The last fragment ORs 0x80 onto the
        // running index (2), per `btrtl.c` (`dl_cmd->index |=
        // 0x80`), so it carries 0x82, not a flat 0x80.
        let plan = fragment_plan(504);
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0], (0x00, 0, 252));
        assert_eq!(plan[1], (0x01, 252, 252));
        assert_eq!(plan[2], (0x82, 504, 0));
        // Index cycle: 0..=0x7F, then 1..=0x7F repeating with
        // period 127. 0x7F IS sent (fragment 127), then the
        // counter wraps to 1.
        assert_eq!(fragment_index(126), 0x7E);
        assert_eq!(fragment_index(127), 0x7F);
        assert_eq!(fragment_index(128), 0x01);
        assert_eq!(fragment_index(254), 0x7F);
        assert_eq!(fragment_index(255), 0x01);
        // A single-byte buffer is one last fragment.
        let plan = fragment_plan(1);
        assert_eq!(plan, vec![(0x80, 0, 1)]);
    }

    /// Build a synthetic v2 file: one snippets section with two
    /// subsections (eco 0x06 prio 1, eco 0x07 prio 2) and one
    /// security section with one subsection (eco 0x07, key id
    /// 0x42, prio 0). ROM version 0x06 keeps eco 0x07 only.
    fn synthetic_v2() -> Vec<u8> {
        let mut fw = Vec::new();
        fw.extend_from_slice(SIG_V2);
        fw.extend_from_slice(&[0u8; 8]);
        fw.extend_from_slice(&2u32.to_le_bytes());
        // Section 1: snippets.
        let mut sec1 = Vec::new();
        sec1.extend_from_slice(&2u16.to_le_bytes());
        sec1.extend_from_slice(&0u16.to_le_bytes());
        sec1.push(0x06);
        sec1.push(1);
        sec1.extend_from_slice(&[0, 0]);
        sec1.extend_from_slice(&2u32.to_le_bytes());
        sec1.extend_from_slice(b"AA");
        sec1.push(0x07);
        sec1.push(2);
        sec1.extend_from_slice(&[0, 0]);
        sec1.extend_from_slice(&2u32.to_le_bytes());
        sec1.extend_from_slice(b"BB");
        fw.extend_from_slice(&SEC_OP_SNIPPETS.to_le_bytes());
        fw.extend_from_slice(&(sec1.len() as u32).to_le_bytes());
        fw.extend_from_slice(&sec1);
        // Section 2: security header, key id 0x42.
        let mut sec2 = Vec::new();
        sec2.extend_from_slice(&1u16.to_le_bytes());
        sec2.extend_from_slice(&0u16.to_le_bytes());
        sec2.push(0x07);
        sec2.push(0);
        sec2.push(0x42);
        sec2.push(0);
        sec2.extend_from_slice(&2u32.to_le_bytes());
        sec2.extend_from_slice(b"CC");
        fw.extend_from_slice(&SEC_OP_SECURITY_HEADER.to_le_bytes());
        fw.extend_from_slice(&(sec2.len() as u32).to_le_bytes());
        fw.extend_from_slice(&sec2);
        // Extension trailer, in forward order: the project-id
        // instruction [project_id, length, opcode] = [14, 1,
        // 0x00], then a dummy instruction the backward walk
        // must skip ([payload 0xAA 0xBB, data 0x99, length 2,
        // opcode 0x55]), then the extension signature at the
        // very end of the file, as Linux's extension check
        // requires (`fw_data + fw_len - 4`). The v2 section
        // parser cuts the last 7 bytes as a guard (the minimal
        // trailer: 3-byte last instruction + 4-byte signature);
        // the section loop stops after `num_sections`
        // regardless, so the longer trailer here is never read
        // as section data — exactly as in real files, whose
        // trailers are variable-length.
        fw.extend_from_slice(&[14, 1, 0x00]);
        fw.extend_from_slice(&[0xAA, 0xBB, 0x99, 2, 0x55]);
        fw.extend_from_slice(&EXT_SIG);
        fw
    }

    #[test]
    fn v2_keeps_matching_subsecs_in_prio_order() {
        let fw = synthetic_v2();
        // Key id 0x42 matches the security subsection: prio 0
        // ("CC") sorts before prio 2 ("BB"); eco 0x06 ("AA") is
        // dropped.
        let buf = parse_realtek_firmware(&fw, 0x06, 0x42, 0x8761).unwrap();
        assert_eq!(buf, b"CCBB");
    }

    #[test]
    fn v2_ignores_security_sections_with_zero_key_id() {
        let fw = synthetic_v2();
        let buf = parse_realtek_firmware(&fw, 0x06, 0, 0x8761).unwrap();
        assert_eq!(buf, b"BB");
    }

    #[test]
    fn v2_rejects_unmatched_key_id_subsection() {
        let fw = synthetic_v2();
        // Key id 0x43 matches nothing in the security section,
        // so only the snippets subsection survives.
        let buf = parse_realtek_firmware(&fw, 0x06, 0x43, 0x8761).unwrap();
        assert_eq!(buf, b"BB");
    }

    #[test]
    fn v2_rejects_no_matching_patch() {
        let fw = synthetic_v2();
        assert_eq!(
            parse_realtek_firmware(&fw, 0x09, 0x42, 0x8761),
            Err(RtlError::NoPatchForRomVersion)
        );
    }
}
