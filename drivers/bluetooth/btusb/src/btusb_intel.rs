// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel USB Bluetooth firmware setup.
//!
//! Intel combo controllers enumerate in a bootloader mode that only
//! understands vendor commands; the operational firmware (`.sfi`)
//! must be downloaded over "secure send" before normal HCI works,
//! then booted with the Intel Reset, then configured with the
//! device-specific DDC parameters (`.ddc`).
//!
//! Reference: Linux `drivers/bluetooth/btintel.c` +
//! `drivers/bluetooth/btusb.c` (`btusb_setup_intel_newgen`,
//! `btusb_intel_download_firmware_newgen`, `btintel_download_fw_tlv`,
//! `btintel_secure_send`, `btintel_load_ddc_config`), GPL-2.0,
//! consulted under NARF's GPL-2.0-or-later licensing.
//!
//! Three families (Linux `btintel_setup_combined`):
//!
//! - TLV parts, hw variants 0x17–0x1D (AX210, AX211, BE200, …) and
//!   0x1E / 0x1F / 0x22 (BlazarI, Scorpius Peak, BlazarIW). From
//!   0x1E on, the ROM first loads an intermediate loader
//!   (`ibt-<cnvi>-<cnvr>-iml.sfi`), which boots, reports its own
//!   version with a firmware id, and takes the operational image
//!   (`ibt-<cnvi>-<cnvr>-<fw_id>.sfi`) in a second download and boot.
//!   Between the two, BlazarI / BlazarIW B0 and Scorpius Peak get the
//!   board's DSBR drive strength (from the `UefiCnvCommonDSBR` UEFI
//!   variable, or disabled), as do Gale Peak2 and BlazarU once
//!   operational.
//! - Legacy bootloader parts, hw variants 0x0B / 0x0C / 0x11–0x14,
//!   which share the secure-send machinery with an RSA-only header.
//! - Legacy ROM parts, hw variants 0x07 / 0x08 (PIDs 0x07dc, 0x0a2a,
//!   0x0aa7): no download; an `ibt-hw-….bseq` patch file of scripted
//!   commands and expected events is replayed in manufacturer mode
//!   (`btintel_legacy_rom_setup`), and the part runs its ROM firmware
//!   when there is no patch.
//!
//! Bootloader sequence:
//!
//! 1. Read Version — opcode 0xFC05 with one 0xFF parameter, as
//!    Linux's `btintel_setup_combined` sends to every part. A reply
//!    of exactly the 10-byte `intel_version` struct with platform
//!    0x37 is a legacy part (`fw_variant` 0x06 = bootloader, 0x23 =
//!    operational); anything else is a TLV stream (`img_type` 0x01 =
//!    bootloader, 0x03 = operational firmware already running, skip
//!    to DDC). A TLV reply naming a legacy variant (JfP … CcP
//!    operational firmware answers both formats) is re-read with no
//!    parameter and handled as legacy, as Linux does.
//! 2. Read Boot Params — opcode 0xFC0D (26-byte `intel_boot_params`).
//! 3. Firmware selection: the name Linux computes from the version
//!    (`btintel_get_fw_name_tlv` / `btintel_get_fw_name`) under the
//!    `intel/` prefix first. For the PIDs narf first supported
//!    (0x0026 / 0x0029 / 0x0032 / 0x0033 / 0x0036) the provisioned
//!    pairs named by `narf_bluetooth::btusb_quirks::firmware_paths`
//!    stay as a fallback; any other part loads only the image its
//!    own version names, so it never boots another chip's image.
//! 4. If the image's embedded build (in its Write Boot Params
//!    command, opcode 0xFC0E) matches the running build, the
//!    download is skipped and only the boot runs.
//! 5. Download: CSS header validation, then secure-send fragments
//!    (opcode 0xFC09; first byte = fragment type, ≤ 252 payload
//!    bytes per command, each acked by Command Complete):
//!    RSA header (type 0x00 Init 128 B, 0x03 PKey 256 B, 0x02 Sign
//!    256 B from offset 388) or, for hw variants ≥ 0x17 with an
//!    ECDSA secure-boot engine, the ECDSA header at offset 644
//!    (128 / 96 / 96 B); then the payload as type 0x01 Data
//!    fragments grouped on 4-byte-aligned HCI-command boundaries.
//!    The bootloader then reports its verdict in vendor event
//!    0xFF/0x06, which must be all zeros.
//! 6. Boot: Intel Reset — opcode 0xFC01, params
//!    {reset_type 0x00, patch_enable 0x01, ddc_reload 0x00,
//!    boot_option 0x01, boot_param} — then wait up to 5 s for the
//!    bootup event 0xFF/0x02.
//! 7. DDC: each record of the `.ddc` file as one Intel Write DDC
//!    command (opcode 0xFC8B), best-effort — the device works
//!    without DDC parameters.
//!
//! The pure helpers (`IntelVersionTlv::parse`, `header_fragments`,
//! `payload_fragments`, `scan_boot_param`, `validate_css`) carry the
//! conversation fixtures; the async glue is a thin loop over them
//! through `btusb::send_command_and_await_complete`.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_bluetooth::btusb_quirks::{self, Quirk};

use crate::btusb::{self, BtUsbError};
use crate::xhci::Xhci;

/// Intel Read Version (vendor opcode 0xFC05).
const OP_READ_VERSION: u16 = 0xFC05;
/// Intel Read Boot Params (vendor opcode 0xFC0D).
const OP_READ_BOOT_PARAMS: u16 = 0xFC0D;
/// Write Boot Params command embedded in `.sfi` images (0xFC0E).
const OP_WRITE_BOOT_PARAMS: u16 = 0xFC0E;
/// Intel Secure Send (vendor opcode 0xFC09).
const OP_SECURE_SEND: u16 = 0xFC09;
/// Intel Reset (vendor opcode 0xFC01).
const OP_INTEL_RESET: u16 = 0xFC01;
/// Intel Write DDC (vendor opcode 0xFC8B).
const OP_WRITE_DDC: u16 = 0xFC8B;

/// RSA secure-boot header length at the start of every `.sfi`.
const RSA_HEADER_LEN: usize = 644;
/// ECDSA header length, present after the RSA header on hw ≥ 0x17.
const ECDSA_HEADER_LEN: usize = 320;
/// Offset of the ECDSA header inside the image.
const ECDSA_OFFSET: usize = RSA_HEADER_LEN;
/// CSS header version field offset (bytes 8..12 of a CSS header).
const CSS_HEADER_OFFSET: usize = 8;
/// CSS header version for RSA images.
const CSS_VER_RSA: u32 = 0x0001_0000;
/// CSS header version for ECDSA images.
const CSS_VER_ECDSA: u32 = 0x0002_0000;
/// Max payload bytes per secure-send command (253-byte HCI parameter
/// limit minus the fragment-type byte).
const FRAGMENT_PAYLOAD_MAX: usize = 252;

// Version TLV type tags (`btintel.h` `enum intel_tlv_type`): numbered
// consecutively from CNVI_TOP = 0x10, except FW_ID = 0x50. The
// btintel-pcie driver's `fw.rs` carries the same table.
const TLV_CNVI_TOP: u8 = 0x10;
const TLV_CNVR_TOP: u8 = 0x11;
const TLV_CNVI_BT: u8 = 0x12;
const TLV_CNVR_BT: u8 = 0x13;
const TLV_DEV_REV_ID: u8 = 0x16;
const TLV_IMAGE_TYPE: u8 = 0x1C;
const TLV_TIME_STAMP: u8 = 0x1D;
const TLV_BUILD_TYPE: u8 = 0x1E;
const TLV_BUILD_NUM: u8 = 0x1F;
const TLV_SECURE_BOOT: u8 = 0x28;
const TLV_OTP_LOCK: u8 = 0x2A;
const TLV_API_LOCK: u8 = 0x2B;
const TLV_DEBUG_LOCK: u8 = 0x2C;
const TLV_MIN_FW: u8 = 0x2D;
const TLV_LIMITED_CCE: u8 = 0x2E;
const TLV_SBE_TYPE: u8 = 0x2F;
const TLV_FW_ID: u8 = 0x50;
/// `BTINTEL_FWID_MAXLEN`: the firmware id string's buffer.
const FWID_MAXLEN: usize = 64;

/// `img_type` value for bootloader mode.
const IMG_TYPE_BOOTLOADER: u8 = 0x01;
/// `img_type` value for the intermediate loader (IML) that hw
/// variants 0x1E and later boot between the ROM and the operational
/// image.
const IMG_TYPE_IML: u8 = 0x02;
/// `img_type` value for operational firmware.
const IMG_TYPE_OPERATIONAL: u8 = 0x03;
/// Legacy `fw_variant` value for bootloader mode.
const FW_VARIANT_BOOTLOADER: u8 = 0x06;
/// Legacy `fw_variant` value for operational firmware.
const FW_VARIANT_OPERATIONAL: u8 = 0x23;
/// Hardware platform every supported Intel Bluetooth part reports.
const HW_PLATFORM: u8 = 0x37;
/// Length of the legacy `intel_version` reply, status included.
const LEGACY_VERSION_LEN: usize = 10;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum IntelError {
    /// A vendor command failed at the HCI layer.
    Transport(BtUsbError),
    /// Version response did not parse.
    Version,
    /// Hardware platform is not 0x37.
    UnsupportedPlatform,
    /// Hardware variant is not one this loader supports.
    UnsupportedVariant,
    /// Image type / firmware variant is neither bootloader nor
    /// operational.
    UnsupportedImage,
    /// Bootloader requires limited Command Complete mode; the
    /// download here needs one ack per fragment.
    LimitedCce,
    /// Secure-boot engine type is neither RSA (0) nor ECDSA (1).
    SecureBootEngine,
    /// Boot-params response did not parse or reported an error.
    BootParams,
    /// No provisioned `.sfi` image for this controller.
    FirmwareUnavailable,
    /// The `.sfi` image failed CSS / structure validation, or a
    /// `.bseq` patch file did not parse.
    FirmwareInvalid,
    /// The bootloader's secure-send verdict refused the image.
    FirmwareRejected,
}

impl From<BtUsbError> for IntelError {
    fn from(e: BtUsbError) -> Self {
        IntelError::Transport(e)
    }
}

/// Parsed Intel version TLV stream (newgen devices).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct IntelVersionTlv {
    pub cnvi_top: u32,
    pub cnvr_top: u32,
    pub cnvi_bt: u32,
    pub cnvr_bt: u32,
    pub dev_rev_id: u16,
    pub img_type: u8,
    pub limited_cce: u8,
    pub sbe_type: u8,
    pub min_fw_build_nn: u8,
    pub min_fw_build_cw: u8,
    pub min_fw_build_yy: u8,
    /// Firmware id the IML and operational images report; names the
    /// operational image on hw variants 0x1E and later. Empty when
    /// the TLV is absent.
    pub fw_id: String,
}

impl IntelVersionTlv {
    /// Parse a Read Version return-params block: status byte first,
    /// then `{type, len, value}` TLVs (`btintel_parse_version_tlv`).
    pub(crate) fn parse(ret: &[u8]) -> Option<Self> {
        if ret.is_empty() || ret[0] != 0 {
            return None;
        }
        let mut ver = Self::default();
        let mut i = 1;
        while i < ret.len() {
            if i + 2 > ret.len() {
                return None;
            }
            let ty = ret[i];
            let len = ret[i + 1] as usize;
            if i + 2 + len > ret.len() {
                return None;
            }
            let val = &ret[i + 2..i + 2 + len];
            let le32 = |v: &[u8]| -> u32 {
                if v.len() >= 4 {
                    u32::from_le_bytes([v[0], v[1], v[2], v[3]])
                } else {
                    0
                }
            };
            match ty {
                TLV_CNVI_TOP => ver.cnvi_top = le32(val),
                TLV_CNVR_TOP => ver.cnvr_top = le32(val),
                TLV_CNVI_BT => ver.cnvi_bt = le32(val),
                TLV_CNVR_BT => ver.cnvr_bt = le32(val),
                TLV_DEV_REV_ID => {
                    if val.len() >= 2 {
                        ver.dev_rev_id = u16::from_le_bytes([val[0], val[1]]);
                    }
                }
                TLV_IMAGE_TYPE => ver.img_type = *val.first()?,
                // An operational image reports its running build as a
                // calendar week / year time stamp and a build number;
                // a bootloader reports the minimum it accepts in
                // MIN_FW, which comes later in the stream and wins.
                TLV_TIME_STAMP => {
                    if val.len() >= 2 {
                        ver.min_fw_build_cw = val[0];
                        ver.min_fw_build_yy = val[1];
                    }
                }
                TLV_BUILD_NUM => ver.min_fw_build_nn = *val.first()?,
                TLV_MIN_FW => {
                    if val.len() >= 3 {
                        ver.min_fw_build_nn = val[0];
                        ver.min_fw_build_cw = val[1];
                        ver.min_fw_build_yy = val[2];
                    }
                }
                TLV_LIMITED_CCE => ver.limited_cce = *val.first()?,
                TLV_SBE_TYPE => ver.sbe_type = *val.first()?,
                // `snprintf("%s")`: the string up to its first NUL.
                TLV_FW_ID => {
                    let id = &val[..val.len().min(FWID_MAXLEN - 1)];
                    let id = id.split(|b| *b == 0).next().unwrap_or(&[]);
                    ver.fw_id = core::str::from_utf8(id)
                        .map(String::from)
                        .unwrap_or_default();
                }
                // BUILD_TYPE / SECURE_BOOT / the lock flags and
                // unknown tags are informational for this loader.
                TLV_BUILD_TYPE | TLV_SECURE_BOOT | TLV_OTP_LOCK | TLV_API_LOCK | TLV_DEBUG_LOCK => {
                }
                _ => {}
            }
            i += 2 + len;
        }
        Some(ver)
    }

    /// Hardware platform packed in `cnvi_bt` (must be 0x37):
    /// bits 8..16, Linux `INTEL_HW_PLATFORM`.
    pub(crate) fn hw_platform(&self) -> u8 {
        ((self.cnvi_bt >> 8) & 0xFF) as u8
    }

    /// Hardware variant packed in `cnvi_bt` (0x17 TyP = AX210, …).
    pub(crate) fn hw_variant(&self) -> u8 {
        ((self.cnvi_bt >> 16) & 0x3F) as u8
    }
}

/// Parsed legacy `intel_version` struct (10 bytes incl. status).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct IntelVersion {
    pub hw_platform: u8,
    pub hw_variant: u8,
    pub hw_revision: u8,
    pub fw_variant: u8,
    pub fw_revision: u8,
    pub fw_build_num: u8,
    pub fw_build_ww: u8,
    pub fw_build_yy: u8,
    /// Patch a ROM part is running; 0 when unpatched.
    pub fw_patch_num: u8,
}

impl IntelVersion {
    pub(crate) fn parse(ret: &[u8]) -> Option<Self> {
        if ret.len() < 10 || ret[0] != 0 {
            return None;
        }
        Some(Self {
            hw_platform: ret[1],
            hw_variant: ret[2],
            hw_revision: ret[3],
            fw_variant: ret[4],
            fw_revision: ret[5],
            fw_build_num: ret[6],
            fw_build_ww: ret[7],
            fw_build_yy: ret[8],
            fw_patch_num: ret[9],
        })
    }
}

/// Whether a Read Version reply is the legacy fixed struct rather
/// than a TLV stream: exactly [`LEGACY_VERSION_LEN`] bytes with the
/// Intel platform in byte 1 (Linux `btintel_setup_combined`).
pub(crate) fn is_legacy_version(ret: &[u8]) -> bool {
    ret.len() == LEGACY_VERSION_LEN && ret[1] == HW_PLATFORM
}

/// Linux `INTEL_CNVX_TOP_PACK_SWAB(INTEL_CNVX_TOP_TYPE(top),
/// INTEL_CNVX_TOP_STEP(top))`: the 12-bit type and 4-bit step of a
/// CNVi / CNVr top register, packed and byte-swapped.
pub(crate) fn cnvx_top_pack(top: u32) -> u16 {
    let ty = (top & 0x0fff) as u16;
    let step = ((top >> 24) & 0x0f) as u16;
    ((ty << 4) | step).swap_bytes()
}

/// Firmware basename (no `intel/` prefix, no extension) for a TLV
/// part, Linux `btintel_get_fw_name_tlv`: `ibt-<cnvi>-<cnvr>`. Hw
/// variants 0x1E and later boot an intermediate loader first, so
/// their ROM bootloader asks for `ibt-<cnvi>-<cnvr>-iml`, and the
/// loader and operational images name the operational image by the
/// firmware id they report, `ibt-<cnvi>-<cnvr>-<fw_id>` (the plain
/// name when no id is reported).
pub(crate) fn tlv_firmware_base(ver: &IntelVersionTlv) -> String {
    let cnvi = cnvx_top_pack(ver.cnvi_top);
    let cnvr = cnvx_top_pack(ver.cnvr_top);
    if ver.hw_variant() >= FIRST_IML_HW_VARIANT {
        if ver.img_type == IMG_TYPE_BOOTLOADER {
            return format!("ibt-{cnvi:04x}-{cnvr:04x}-iml");
        }
        if !ver.fw_id.is_empty() {
            return format!("ibt-{cnvi:04x}-{cnvr:04x}-{}", ver.fw_id);
        }
    }
    format!("ibt-{cnvi:04x}-{cnvr:04x}")
}

/// First hw variant (BlazarI) that boots an intermediate loader.
const FIRST_IML_HW_VARIANT: u8 = 0x1E;

/// TLV hw variants this loader brings up: the btusb list in Linux
/// v6.18 `btintel_setup_combined` (TyP, Slr, Slr-F, Mgr, GaP, BlazarU,
/// BlazarI, Scorpius Peak, BlazarIW).
pub(crate) fn tlv_variant_supported(variant: u8) -> bool {
    matches!(
        variant,
        0x17 | 0x18 | 0x19 | 0x1B | 0x1C | 0x1D | 0x1E | 0x1F | 0x22
    )
}

/// Firmware basename for a legacy bootloader part, Linux
/// `btintel_get_fw_name`: `ibt-<variant>-<dev_revid>` for SfP / WsP
/// (which needs the boot params), `ibt-<variant>-<hw_rev>-<fw_rev>`
/// for JfP … CcP. `None` for any other variant, or SfP / WsP without
/// boot params.
pub(crate) fn legacy_firmware_base(ver: &IntelVersion, dev_revid: Option<u16>) -> Option<String> {
    match ver.hw_variant {
        0x0B | 0x0C => dev_revid.map(|revid| format!("ibt-{}-{}", ver.hw_variant, revid)),
        0x11..=0x14 => Some(format!(
            "ibt-{}-{}-{}",
            ver.hw_variant, ver.hw_revision, ver.fw_revision
        )),
        _ => None,
    }
}

/// Whether the provisioned [`btusb_quirks::firmware_paths`] pairs may
/// stand in for the computed name: only for the PIDs they were
/// staged for.
pub(crate) fn uses_provisioned_fallback(product_id: u16) -> bool {
    matches!(product_id, 0x0026 | 0x0029 | 0x0032 | 0x0033 | 0x0036)
}

/// Parsed `intel_boot_params` (fields this loader uses).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct IntelBootParams {
    pub dev_revid: u16,
    pub min_fw_build_nn: u8,
    pub min_fw_build_cw: u8,
    pub min_fw_build_yy: u8,
}

impl IntelBootParams {
    /// Layout (status byte first): status, otp_format, otp_content,
    /// otp_patch, dev_revid(2 LE), secure_boot, key_from_hdr,
    /// key_type, otp_lock, api_lock, debug_lock, otp_bdaddr(6),
    /// min_fw_build_nn, min_fw_build_cw, min_fw_build_yy,
    /// limited_cce, unlocked_state — 23 bytes.
    pub(crate) fn parse(ret: &[u8]) -> Option<Self> {
        if ret.len() < 23 || ret[0] != 0 {
            return None;
        }
        Some(Self {
            dev_revid: u16::from_le_bytes([ret[4], ret[5]]),
            min_fw_build_nn: ret[18],
            min_fw_build_cw: ret[19],
            min_fw_build_yy: ret[20],
        })
    }
}

/// One secure-send fragment of a header: `(fragment_type, offset,
/// len)` into the image.
pub(crate) type HeaderFragment = (u8, usize, usize);

/// Header fragment plan (`btintel_sfi_rsa_header_secure_send` /
/// `btintel_sfi_ecdsa_header_secure_send`).
pub(crate) fn header_fragments(image: &[u8], ecdsa: bool) -> Option<Vec<HeaderFragment>> {
    if ecdsa {
        if image.len() < ECDSA_OFFSET + ECDSA_HEADER_LEN {
            return None;
        }
        Some(alloc::vec![
            (0x00, ECDSA_OFFSET, 128),
            (0x03, ECDSA_OFFSET + 128, 96),
            (0x02, ECDSA_OFFSET + 224, 96),
        ])
    } else {
        if image.len() < RSA_HEADER_LEN {
            return None;
        }
        Some(alloc::vec![
            (0x00, 0, 128),
            (0x03, 128, 256),
            (0x02, 388, 256),
        ])
    }
}

/// Payload fragment plan (`btintel_download_firmware_payload`): walk
/// the image's embedded HCI commands from `offset`, accumulating
/// commands until the accumulated length is 4-byte aligned; each
/// aligned run is one type 0x01 Data fragment. `None` for a
/// malformed image (truncated command, or a trailing unaligned run —
/// Linux rejects those too).
pub(crate) fn payload_fragments(image: &[u8], offset: usize) -> Option<Vec<(usize, usize)>> {
    let mut out = Vec::new();
    let mut run_start = offset;
    let mut run_len = 0usize;
    let mut pos = offset;
    while pos < image.len() {
        if pos + 3 > image.len() {
            return None;
        }
        let plen = image[pos + 2] as usize;
        let cmd_len = 3 + plen;
        if pos + cmd_len > image.len() {
            return None;
        }
        run_len += cmd_len;
        pos += cmd_len;
        if run_len % 4 == 0 {
            out.push((run_start, run_len));
            run_start = pos;
            run_len = 0;
        }
    }
    if run_len != 0 {
        return None;
    }
    Some(out)
}

/// Find the Write Boot Params command embedded in the image payload
/// and extract `(boot_addr, build_num, build_ww, build_yy)`
/// (`btintel_firmware_version`).
pub(crate) fn scan_boot_param(image: &[u8], offset: usize) -> Option<(u32, u8, u8, u8)> {
    let mut pos = offset;
    while pos + 3 <= image.len() {
        let opcode = u16::from_le_bytes([image[pos], image[pos + 1]]);
        let plen = image[pos + 2] as usize;
        if opcode == OP_WRITE_BOOT_PARAMS && plen >= 7 && pos + 3 + 7 <= image.len() {
            let p = &image[pos + 3..];
            return Some((
                u32::from_le_bytes([p[0], p[1], p[2], p[3]]),
                p[4],
                p[5],
                p[6],
            ));
        }
        pos += 3 + plen;
    }
    None
}

/// Validate the CSS headers and decide whether the ECDSA header is
/// the one to send (`btintel_download_fw_tlv`'s checks).
/// Returns `use_ecdsa_header`.
pub(crate) fn validate_css(image: &[u8], hw_variant: u8, sbe_type: u8) -> Result<bool, IntelError> {
    if image.len() < RSA_HEADER_LEN {
        return Err(IntelError::FirmwareInvalid);
    }
    let css_ver = u32::from_le_bytes([
        image[CSS_HEADER_OFFSET],
        image[CSS_HEADER_OFFSET + 1],
        image[CSS_HEADER_OFFSET + 2],
        image[CSS_HEADER_OFFSET + 3],
    ]);
    if css_ver != CSS_VER_RSA {
        return Err(IntelError::FirmwareInvalid);
    }
    if hw_variant <= 0x14 {
        if sbe_type != 0x00 {
            return Err(IntelError::SecureBootEngine);
        }
        return Ok(false);
    }
    if hw_variant >= 0x17 {
        if image.len() < ECDSA_OFFSET + ECDSA_HEADER_LEN || image[ECDSA_OFFSET] != 0x06 {
            return Err(IntelError::FirmwareInvalid);
        }
        let css2 = u32::from_le_bytes([
            image[ECDSA_OFFSET + CSS_HEADER_OFFSET],
            image[ECDSA_OFFSET + CSS_HEADER_OFFSET + 1],
            image[ECDSA_OFFSET + CSS_HEADER_OFFSET + 2],
            image[ECDSA_OFFSET + CSS_HEADER_OFFSET + 3],
        ]);
        if css2 != CSS_VER_ECDSA {
            return Err(IntelError::FirmwareInvalid);
        }
        return Ok(sbe_type == 0x01);
    }
    Err(IntelError::UnsupportedVariant)
}

/// Build one secure-send command's parameters: fragment-type byte +
/// up to [`FRAGMENT_PAYLOAD_MAX`] payload bytes.
pub(crate) fn secure_send_params(fragment_type: u8, chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + chunk.len());
    out.push(fragment_type);
    out.extend_from_slice(chunk);
    out
}

async fn secure_send(link: &Link<'_>, fragment_type: u8, data: &[u8]) -> Result<(), IntelError> {
    for chunk in data.chunks(FRAGMENT_PAYLOAD_MAX) {
        link.command(OP_SECURE_SEND, &secure_send_params(fragment_type, chunk))
            .await?;
    }
    Ok(())
}

/// Select the firmware for this controller: `intel/<base>.sfi` (with
/// `intel/<base>.ddc`) when the version names a `base` and that image
/// opens, else — only when `fallback` is set — the first
/// `btusb_quirks` Intel pair whose `.sfi` opens. Returns the blob cap
/// and the `.ddc` name (if any).
fn select_firmware(
    base: Option<&str>,
    fallback: bool,
) -> Option<(
    narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>,
    Option<String>,
)> {
    if let Some(base) = base {
        if let Some(cap) = btusb::firmware_cap(&format!("intel/{base}.sfi")) {
            return Some((cap, Some(format!("intel/{base}.ddc"))));
        }
    }
    if !fallback {
        return None;
    }
    for (sfi, ddc) in btusb_quirks::firmware_paths(Quirk::Intel) {
        let name = format!("intel/{sfi}");
        if let Some(cap) = btusb::firmware_cap(&name) {
            return Some((cap, ddc.map(|d| format!("intel/{d}"))));
        }
    }
    None
}

/// Apply the `.ddc` configuration file, best-effort: each record is
/// `[len][DDC id(2)][value(len-2)]` and goes out as one Write DDC
/// command whose parameter block is the whole record (`len + 1`
/// bytes). Errors are ignored — the device works without DDC.
async fn load_ddc(link: &Link<'_>, ddc_name: &str) {
    let Some(cap) = btusb::firmware_cap(ddc_name) else {
        return;
    };
    let Ok(view) = narf_firmware::view_of(&cap) else {
        return;
    };
    let bytes = view.bytes;
    let mut pos = 0;
    while pos < bytes.len() {
        let rec_len = bytes[pos] as usize + 1;
        if rec_len < 3 || pos + rec_len > bytes.len() {
            break;
        }
        if link
            .command(OP_WRITE_DDC, &bytes[pos..pos + rec_len])
            .await
            .is_err()
        {
            break;
        }
        pos += rec_len;
    }
}

/// A Read Version reply, by format.
enum Version {
    Tlv(IntelVersionTlv),
    Legacy(IntelVersion),
}

async fn read_version(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
) -> Result<Version, IntelError> {
    let ret = btusb::send_command_and_await_complete(
        xhci,
        slot_id,
        interface,
        event_dci,
        OP_READ_VERSION,
        &[0xFF],
    )
    .await?;
    if is_legacy_version(&ret) {
        return IntelVersion::parse(&ret)
            .map(Version::Legacy)
            .ok_or(IntelError::Version);
    }
    let ver = IntelVersionTlv::parse(&ret).ok_or(IntelError::Version)?;
    if ver.hw_platform() != HW_PLATFORM {
        return Err(IntelError::UnsupportedPlatform);
    }
    if !matches!(ver.hw_variant(), 0x11..=0x14) {
        return Ok(Version::Tlv(ver));
    }
    // JfP … CcP operational firmware answers in TLV too, but their
    // firmware names come from the legacy fields: read those.
    let ret = btusb::send_command_and_await_complete(
        xhci,
        slot_id,
        interface,
        event_dci,
        OP_READ_VERSION,
        &[],
    )
    .await?;
    if ret.len() != LEGACY_VERSION_LEN {
        return Err(IntelError::Version);
    }
    IntelVersion::parse(&ret)
        .map(Version::Legacy)
        .ok_or(IntelError::Version)
}

/// HCI Reset (Vol 4 Part E §7.3.2).
const OP_HCI_RESET: u16 = 0x0C03;
/// Intel Manufacturer Mode (vendor opcode 0xFC11): `[1, 0]` enters it,
/// `[0, mode]` leaves it.
const OP_MFG_MODE: u16 = 0xFC11;
/// Intel Set DSBR (vendor opcode 0xFC0A): BRI response drive strength.
const OP_SET_DSBR: u16 = 0xFC0A;
/// The `.bseq` command that loads a patch; its presence decides
/// whether manufacturer mode is left with the patch activated.
const OP_LOAD_PATCH: u16 = 0xFC8E;
/// Vendor-specific event code.
const EVT_VENDOR: u8 = 0xFF;
/// Vendor subevent: the operational (or IML) image finished booting.
const SUBEVT_BOOTUP: u8 = 0x02;
/// Vendor subevent: the bootloader's verdict on a downloaded image.
const SUBEVT_SECURE_SEND_RESULT: u8 = 0x06;
/// Linux allows 5 s for each of the download verdict and the boot.
const BOOT_WAIT_MS: u64 = 5_000;

/// Leave manufacturer mode without a reset.
const MFG_EXIT: u8 = 0x00;
/// Leave manufacturer mode with a reset, patches deactivated.
const MFG_EXIT_RESET_DEACTIVATE: u8 = 0x01;
/// Leave manufacturer mode with a reset, patches activated.
const MFG_EXIT_RESET_ACTIVATE: u8 = 0x02;

/// Whether Linux sends an HCI Reset before the first Read Version:
/// the ROM parts it flags `BTUSB_INTEL_BROKEN_SHUTDOWN_LED` (which
/// leave the controller in rfkill until a reset) or
/// `BTUSB_INTEL_BROKEN_INITIAL_NCMD`.
pub(crate) fn needs_initial_reset(product_id: u16) -> bool {
    matches!(product_id, 0x07dc | 0x0a2a | 0x0aa7)
}

/// Patch file names for a legacy ROM part, in the order Linux tries
/// them (`btintel_legacy_rom_get_fw`): the one for its exact ROM build,
/// then the default patch for its platform and variant. Fields print
/// in unpadded hex.
pub(crate) fn rom_patch_names(ver: &IntelVersion) -> [String; 2] {
    [
        format!(
            "intel/ibt-hw-{:x}.{:x}.{:x}-fw-{:x}.{:x}.{:x}.{:x}.{:x}.bseq",
            ver.hw_platform,
            ver.hw_variant,
            ver.hw_revision,
            ver.fw_variant,
            ver.fw_revision,
            ver.fw_build_num,
            ver.fw_build_ww,
            ver.fw_build_yy
        ),
        format!(
            "intel/ibt-hw-{:x}.{:x}.bseq",
            ver.hw_platform, ver.hw_variant
        ),
    ]
}

/// One scripted step of a `.bseq` patch file: a command and the event
/// it must answer with (the last of the events listed after it).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct BseqStep {
    pub opcode: u16,
    /// `(offset, len)` of the command parameters in the file.
    pub params: (usize, usize),
    pub event: u8,
    /// `(offset, len)` of the expected event parameters.
    pub event_params: (usize, usize),
}

/// Split a `.bseq` file into its steps (`btintel_legacy_rom_patching`):
/// each is `0x01`, an HCI command header (opcode LE16, length) and its
/// parameters, then one or more `0x02`, HCI event header (code,
/// length) and parameters. `None` for a file that does not parse, which
/// Linux treats as corrupt.
pub(crate) fn bseq_steps(file: &[u8]) -> Option<Vec<BseqStep>> {
    let mut steps = Vec::new();
    let mut pos = 0;
    while pos < file.len() {
        if file[pos] != 0x01 || pos + 4 > file.len() {
            return None;
        }
        let opcode = u16::from_le_bytes([file[pos + 1], file[pos + 2]]);
        let plen = file[pos + 3] as usize;
        pos += 4;
        if pos + plen > file.len() {
            return None;
        }
        let params = (pos, plen);
        pos += plen;
        let mut event = None;
        while pos + 3 <= file.len() && file[pos] == 0x02 {
            let code = file[pos + 1];
            let elen = file[pos + 2] as usize;
            pos += 3;
            if pos + elen > file.len() {
                return None;
            }
            event = Some((code, (pos, elen)));
            pos += elen;
        }
        let (event, event_params) = event?;
        steps.push(BseqStep {
            opcode,
            params,
            event,
            event_params,
        });
    }
    Some(steps)
}

/// Whether Linux sends the DSBR command for this controller in the
/// image it is now running (`btintel_set_dsbr`, by CNVi top type):
/// BlazarI / BlazarIW B0 and Scorpius Peak in the intermediate loader,
/// Gale Peak2 and BlazarU in the operational image over USB.
pub(crate) fn dsbr_required(ver: &IntelVersionTlv) -> bool {
    let step = (ver.cnvi_top >> 24) & 0x0f;
    match ver.cnvi_top & 0x0fff {
        0x900 | 0x901 => ver.img_type == IMG_TYPE_IML && step == 0x01,
        0x910 | 0x930 => ver.img_type == IMG_TYPE_OPERATIONAL,
        0xA00 => ver.img_type == IMG_TYPE_IML,
        _ => false,
    }
}

/// DSBR command parameters from the board's DSBR word: bit 0 enables
/// it, bits 4..8 are the value. Platforms without the UEFI variable
/// send the disabled default, as Linux does.
pub(crate) fn dsbr_params(dsbr: u32) -> [u8; 2] {
    [(dsbr & 1) as u8, ((dsbr >> 4) & 0x0f) as u8]
}

/// The board's DSBR word from the `UefiCnvCommonDSBR` UEFI variable
/// (`struct btintel_dsbr { u8 header; u32 dsbr; }`), if it has one.
fn board_dsbr() -> Option<u32> {
    let guid = narf_efi::runtime::EfiGuid::new(
        0xe65d_8884,
        0xd4af,
        0x4b20,
        [0x8d, 0x03, 0x77, 0x2e, 0xcc, 0x3d, 0xa5, 0x31],
    );
    // SAFETY: called from the bind task, with runtime services
    // installed for the life of the kernel.
    let data = unsafe { narf_efi::runtime::get_variable("UefiCnvCommonDSBR", &guid) }.ok()?;
    (data.len() == 5).then(|| u32::from_le_bytes([data[1], data[2], data[3], data[4]]))
}

/// Run the Intel firmware setup for a just-configured USB Bluetooth
/// controller. On success the controller is running operational
/// firmware (or already was) and the generic bring-up may proceed.
pub(crate) async fn setup_intel(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
    product_id: u16,
) -> Result<(), IntelError> {
    let link = Link {
        xhci,
        slot_id,
        interface,
        event_dci,
    };
    if needs_initial_reset(product_id) {
        link.command(OP_HCI_RESET, &[]).await?;
    }
    let fallback = uses_provisioned_fallback(product_id);
    match read_version(xhci, slot_id, interface, event_dci).await? {
        Version::Legacy(ver) => {
            if ver.hw_platform != HW_PLATFORM {
                return Err(IntelError::UnsupportedPlatform);
            }
            match ver.hw_variant {
                0x07 | 0x08 => legacy_rom_setup(&link, &ver).await,
                0x0B | 0x0C | 0x11..=0x14 => legacy_bootloader_setup(&link, &ver, fallback).await,
                _ => Err(IntelError::UnsupportedVariant),
            }
        }
        Version::Tlv(ver) => tlv_bootloader_setup(&link, ver, fallback).await,
    }
}

/// The controller a setup talks to.
struct Link<'a> {
    xhci: &'a Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
}

impl Link<'_> {
    async fn command(&self, opcode: u16, params: &[u8]) -> Result<Vec<u8>, IntelError> {
        Ok(btusb::send_command_and_await_complete(
            self.xhci,
            self.slot_id,
            self.interface,
            self.event_dci,
            opcode,
            params,
        )
        .await?)
    }

    /// Wait for the Intel vendor event `subevent`, returning its
    /// parameters after the subevent byte.
    async fn vendor_event(&self, subevent: u8) -> Result<Vec<u8>, IntelError> {
        let event = btusb::await_event(
            self.xhci,
            self.slot_id,
            self.event_dci,
            BOOT_WAIT_MS,
            |event| {
                if event.code == EVT_VENDOR && event.params.first() == Some(&subevent) {
                    btusb::EventMatch::Take
                } else {
                    btusb::EventMatch::Skip
                }
            },
        )
        .await?;
        Ok(event.params[1..].to_vec())
    }
}

/// Legacy ROM parts (WP 0x07, StP 0x08): no download, only a `.bseq`
/// patch replayed in manufacturer mode (`btintel_legacy_rom_setup`).
/// A part with no patch file, or one already patched, runs its ROM
/// firmware; a patch that fails partway is deactivated, as in Linux.
async fn legacy_rom_setup(link: &Link<'_>, ver: &IntelVersion) -> Result<(), IntelError> {
    if ver.fw_patch_num != 0 {
        return Ok(());
    }
    let Some(cap) = rom_patch_names(ver)
        .iter()
        .find_map(|name| btusb::firmware_cap(name))
    else {
        return Ok(());
    };
    let view = narf_firmware::view_of(&cap).map_err(|_| IntelError::FirmwareUnavailable)?;
    let file = view.bytes;
    let steps = bseq_steps(file).ok_or(IntelError::FirmwareInvalid)?;

    link.command(OP_MFG_MODE, &[0x01, 0x00]).await?;
    let mut patched = false;
    let mut failed = false;
    for step in &steps {
        let (p_off, p_len) = step.params;
        let (e_off, e_len) = step.event_params;
        match btusb::send_command_and_await_event(
            link.xhci,
            link.slot_id,
            link.interface,
            link.event_dci,
            step.opcode,
            &file[p_off..p_off + p_len],
            step.event,
        )
        .await
        {
            Ok(got) if got == file[e_off..e_off + e_len] => {
                patched |= step.opcode == OP_LOAD_PATCH;
            }
            _ => {
                failed = true;
                break;
            }
        }
    }
    let exit = if failed {
        MFG_EXIT_RESET_DEACTIVATE
    } else if patched {
        MFG_EXIT_RESET_ACTIVATE
    } else {
        MFG_EXIT
    };
    link.command(OP_MFG_MODE, &[0x00, exit]).await?;
    if exit != MFG_EXIT {
        // The reset restarts the controller; let what it queued go.
        btusb::drain_pending_events(link.xhci, link.slot_id, link.event_dci, 200).await;
    }
    Ok(())
}

/// Legacy bootloader parts (SfP / WsP 0x0B / 0x0C, JfP … CcP
/// 0x11–0x14): RSA-signed `.sfi` over secure send.
async fn legacy_bootloader_setup(
    link: &Link<'_>,
    ver: &IntelVersion,
    fallback: bool,
) -> Result<(), IntelError> {
    match ver.fw_variant {
        FW_VARIANT_OPERATIONAL => {
            // Already running: apply DDC if a file is there.
            let base = legacy_firmware_base(ver, None);
            if let Some((_cap, Some(ddc_name))) = select_firmware(base.as_deref(), fallback) {
                load_ddc(link, &ddc_name).await;
            }
            Ok(())
        }
        FW_VARIANT_BOOTLOADER => {
            let boot_params = read_boot_params(link).await?;
            let base = legacy_firmware_base(ver, Some(boot_params.dev_revid));
            let (cap, ddc_name) = select_firmware(base.as_deref(), fallback)
                .ok_or(IntelError::FirmwareUnavailable)?;
            let view = narf_firmware::view_of(&cap).map_err(|_| IntelError::FirmwareUnavailable)?;
            download_and_boot(
                link,
                view.bytes,
                ver.hw_variant,
                0,
                (ver.fw_build_num, ver.fw_build_ww, ver.fw_build_yy),
            )
            .await?;
            if let Some(ddc_name) = &ddc_name {
                load_ddc(link, ddc_name).await;
            }
            Ok(())
        }
        _ => Err(IntelError::UnsupportedImage),
    }
}

/// TLV parts (`btintel_bootloader_setup_tlv`): download the image the
/// version names and boot it; on hw variants 0x1E and later that
/// first image is the intermediate loader (IML), which reports its
/// own version and takes the operational image in a second
/// download-and-boot.
async fn tlv_bootloader_setup(
    link: &Link<'_>,
    mut ver: IntelVersionTlv,
    fallback: bool,
) -> Result<(), IntelError> {
    if ver.hw_platform() != HW_PLATFORM {
        return Err(IntelError::UnsupportedPlatform);
    }
    if !tlv_variant_supported(ver.hw_variant()) {
        return Err(IntelError::UnsupportedVariant);
    }
    match ver.img_type {
        IMG_TYPE_OPERATIONAL => {
            let base = tlv_firmware_base(&ver);
            if let Some((_cap, Some(ddc_name))) = select_firmware(Some(&base), fallback) {
                load_ddc(link, &ddc_name).await;
            }
            return Ok(());
        }
        IMG_TYPE_BOOTLOADER => {
            if ver.limited_cce != 0x00 {
                return Err(IntelError::LimitedCce);
            }
        }
        IMG_TYPE_IML => {}
        _ => return Err(IntelError::UnsupportedImage),
    }
    if ver.sbe_type > 0x01 {
        return Err(IntelError::SecureBootEngine);
    }

    // The provisioned pairs only ever stood in for a first-stage image.
    tlv_download_stage(
        link,
        &ver,
        fallback && ver.hw_variant() < FIRST_IML_HW_VARIANT,
    )
    .await?;
    ver = read_tlv_version(link).await?;

    if dsbr_required(&ver) {
        let params = dsbr_params(board_dsbr().unwrap_or(0));
        link.command(OP_SET_DSBR, &params).await?;
    }

    if ver.img_type == IMG_TYPE_IML {
        tlv_download_stage(link, &ver, false).await?;
    }

    // Linux names the DDC from the version the IML (or the first
    // boot) reported: the operational image's name.
    let base = tlv_firmware_base(&ver);
    if let Some((_cap, Some(ddc_name))) = select_firmware(Some(&base), false) {
        load_ddc(link, &ddc_name).await;
    }
    Ok(())
}

/// Download the image `ver` names and boot it.
async fn tlv_download_stage(
    link: &Link<'_>,
    ver: &IntelVersionTlv,
    fallback: bool,
) -> Result<(), IntelError> {
    let base = tlv_firmware_base(ver);
    let (cap, _ddc) =
        select_firmware(Some(&base), fallback).ok_or(IntelError::FirmwareUnavailable)?;
    let view = narf_firmware::view_of(&cap).map_err(|_| IntelError::FirmwareUnavailable)?;
    download_and_boot(
        link,
        view.bytes,
        ver.hw_variant(),
        ver.sbe_type,
        (
            ver.min_fw_build_nn,
            ver.min_fw_build_cw,
            ver.min_fw_build_yy,
        ),
    )
    .await
}

async fn read_tlv_version(link: &Link<'_>) -> Result<IntelVersionTlv, IntelError> {
    let ret = link.command(OP_READ_VERSION, &[0xFF]).await?;
    IntelVersionTlv::parse(&ret).ok_or(IntelError::Version)
}

async fn read_boot_params(link: &Link<'_>) -> Result<IntelBootParams, IntelError> {
    let ret = link.command(OP_READ_BOOT_PARAMS, &[]).await?;
    IntelBootParams::parse(&ret).ok_or(IntelError::BootParams)
}

/// Download `image` over secure send (unless its build already runs),
/// wait for the bootloader's verdict, then boot it with the Intel
/// Reset and wait for the bootup event (`btintel_download_fw_tlv`,
/// `btintel_download_wait`, `btintel_boot`).
async fn download_and_boot(
    link: &Link<'_>,
    image: &[u8],
    hw_variant: u8,
    sbe_type: u8,
    running_build: (u8, u8, u8),
) -> Result<(), IntelError> {
    let use_ecdsa = validate_css(image, hw_variant, sbe_type)?;
    let payload_offset = if hw_variant >= 0x17 {
        RSA_HEADER_LEN + ECDSA_HEADER_LEN
    } else {
        RSA_HEADER_LEN
    };

    // Skip the download when the image's build is already running;
    // the embedded boot address is still needed for the boot reset.
    let embedded = scan_boot_param(image, payload_offset);
    let already_loaded = matches!(
        embedded,
        Some((_, num, ww, yy)) if (num, ww, yy) == running_build && running_build != (0, 0, 0)
    );
    let boot_param = embedded.map(|(addr, _, _, _)| addr).unwrap_or(0);

    if !already_loaded {
        let fragments = header_fragments(image, use_ecdsa).ok_or(IntelError::FirmwareInvalid)?;
        for (fragment_type, offset, len) in fragments {
            secure_send(link, fragment_type, &image[offset..offset + len]).await?;
        }
        let payload =
            payload_fragments(image, payload_offset).ok_or(IntelError::FirmwareInvalid)?;
        for (offset, len) in payload {
            secure_send(link, 0x01, &image[offset..offset + len]).await?;
        }
        // `struct intel_secure_send_result { u8 result; __le16 opcode;
        // u8 status; }`: anything but zeros means the image was refused.
        let verdict = link.vendor_event(SUBEVT_SECURE_SEND_RESULT).await?;
        if verdict.first().copied().unwrap_or(1) != 0 || verdict.get(3).copied().unwrap_or(0) != 0 {
            return Err(IntelError::FirmwareRejected);
        }
    }

    let mut params = [0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
    params[4..8].copy_from_slice(&boot_param.to_le_bytes());
    link.command(OP_INTEL_RESET, &params).await?;
    link.vendor_event(SUBEVT_BOOTUP).await?;
    Ok(())
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn version_tlv_parses_newgen_fields() {
        // status + CNVI_BT(0x0017_3700) + IMAGE_TYPE(1) +
        // LIMITED_CCE(0) + SBE_TYPE(1) + BUILD_NUM(nn=0x35) +
        // TIME_STAMP(cw=0x28, yy=0x18).
        let mut ret = alloc::vec![0u8];
        ret.extend_from_slice(&[TLV_CNVI_BT, 4]);
        ret.extend_from_slice(&0x0017_3700u32.to_le_bytes());
        ret.extend_from_slice(&[TLV_IMAGE_TYPE, 1, 0x01]);
        ret.extend_from_slice(&[TLV_LIMITED_CCE, 1, 0x00]);
        ret.extend_from_slice(&[TLV_SBE_TYPE, 1, 0x01]);
        ret.extend_from_slice(&[TLV_BUILD_NUM, 4]);
        ret.extend_from_slice(&0x35u32.to_le_bytes());
        ret.extend_from_slice(&[TLV_TIME_STAMP, 2, 0x28, 0x18]);
        let ver = IntelVersionTlv::parse(&ret).unwrap();
        assert_eq!(ver.hw_platform(), 0x37);
        assert_eq!(ver.hw_variant(), 0x17);
        assert_eq!(ver.img_type, 0x01);
        assert_eq!(ver.sbe_type, 0x01);
        assert_eq!(ver.min_fw_build_nn, 0x35);
        assert_eq!(ver.min_fw_build_cw, 0x28);
        assert_eq!(ver.min_fw_build_yy, 0x18);
    }

    #[test]
    fn header_fragment_plans_match_linux_offsets() {
        let image = alloc::vec![0u8; 2048];
        let rsa = header_fragments(&image, false).unwrap();
        assert_eq!(rsa, [(0x00, 0, 128), (0x03, 128, 256), (0x02, 388, 256)]);
        let ecdsa = header_fragments(&image, true).unwrap();
        assert_eq!(ecdsa, [(0x00, 644, 128), (0x03, 772, 96), (0x02, 868, 96)]);
    }

    #[test]
    fn payload_fragments_group_on_aligned_boundaries() {
        // Two commands: 11 bytes (opcode + plen 8) then 5 bytes
        // (plen 2) -> one aligned 16-byte Data fragment. A trailing
        // 3-byte command leaves an unaligned run -> malformed.
        let mut image = alloc::vec![0u8; 964];
        image[964 - 16] = 0x0E;
        image[964 - 15] = 0xFC;
        image[964 - 14] = 8;
        image[964 - 5] = 0x00;
        image[964 - 4] = 0x00;
        image[964 - 3] = 2;
        let frags = payload_fragments(&image, 948).unwrap();
        assert_eq!(frags, [(948, 16)]);
        let mut bad = image.clone();
        bad.extend_from_slice(&[0x00, 0x00, 0x00]);
        assert_eq!(payload_fragments(&bad, 948), None);
    }

    #[test]
    fn scan_boot_param_finds_embedded_command() {
        let mut image = alloc::vec![0u8; 1024];
        // Write Boot Params at offset 964: boot_addr 0x00021000,
        // build 53 / week 40 / year 24.
        image[964] = 0x0E;
        image[965] = 0xFC;
        image[966] = 7;
        image[967..971].copy_from_slice(&0x0002_1000u32.to_le_bytes());
        image[971] = 53;
        image[972] = 40;
        image[973] = 24;
        assert_eq!(
            scan_boot_param(&image, 964),
            Some((0x0002_1000, 53, 40, 24))
        );
        let blank = alloc::vec![0u8; 1024];
        assert_eq!(scan_boot_param(&blank, 964), None);
    }

    #[test]
    fn secure_send_params_prefix_fragment_type() {
        let params = secure_send_params(0x01, &[0xAA; 4]);
        assert_eq!(params.len(), 5);
        assert_eq!(params[0], 0x01);
        assert!(params[1..].iter().all(|b| *b == 0xAA));
    }
}
