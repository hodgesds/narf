// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/broadcom/brcm80211/. See LICENSES.md.

//! Caller management-frame elements through the firmware `vndr_ie` iovar.
//!
//! Linux `brcmf_cfg80211_scan` installs the scan `request->ie` with
//! `brcmf_vif_set_mgmt_ie(vif, BRCMF_VNDR_IE_PRBREQ_FLAG, ...)` before each
//! escan, and `brcmf_cfg80211_connect` installs the CONNECT `sme->ie` with
//! `BRCMF_VNDR_IE_ASSOCREQ_FLAG` before the join — the path a station WPS
//! element (221 / `00:50:f2` / 4) rides into the Association Request. The
//! firmware then appends the installed Vendor Specific elements to every
//! such frame it builds. The bytes are a sequence of
//! `cmd[4] count:u32 pktflag:u32 element` records (`brcmf_vndr_ie`), deleting
//! the previously installed elements before adding the new set.
//!
//! The FullMAC firmware owns the rest of the Probe Request. Linux silently
//! drops elements it cannot express (non-vendor IDs, WPA/WME vendor elements,
//! more than five elements, or entries beyond the saved 512-byte buffer). Here
//! such requests fail before any device write so that a successful scan always
//! carried exactly the caller's elements.

use super::Error;
use alloc::vec::Vec;

/// `BRCMF_VNDR_IE_PRBREQ_FLAG`.
pub(super) const PRBREQ_FLAG: u32 = 0x10;
/// `BRCMF_VNDR_IE_ASSOCREQ_FLAG`.
pub(super) const ASSOCREQ_FLAG: u32 = 0x20;
/// `VNDR_IE_PARSE_LIMIT`.
const PARSE_LIMIT: usize = 5;
/// `IE_MAX_LEN`: size of `vif_saved_ie::probe_req_ie`.
const SAVED_LEN: usize = 512;
/// `VNDR_IE_VSIE_OFFSET`/`VNDR_IE_HDR_SIZE`.
const RECORD_HEADER: usize = 12;
/// Vendor Specific element ID.
const VENDOR_SPECIFIC: u8 = 221;
/// `VS_IE_FIXED_HDR_LEN - TLV_HDR_LEN + 1`: OUI, OUI type and one byte.
const MIN_VENDOR_BODY: usize = 5;

/// Validate caller Probe Request IEs and return them in canonical installed
/// form (the same concatenated byte string, since nothing is dropped).
pub(super) fn parse(mut ies: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let (mut count, mut budget) = (0usize, 0usize);
    while !ies.is_empty() {
        let [id, length, ..] = *ies else {
            return Err(Error::Malformed);
        };
        let end = 2 + usize::from(length);
        let element = ies.get(..end).ok_or(Error::Malformed)?;
        if id != VENDOR_SPECIFIC {
            // Firmware `vndr_ie` has no representation for standard IDs.
            return Err(Error::Unsupported);
        }
        if usize::from(length) < MIN_VENDOR_BODY {
            return Err(Error::Malformed);
        }
        // Firmware generates WPA and WMM/WME elements itself.
        if element[2..5] == [0x00, 0x50, 0xf2] && matches!(element[5], 1 | 2) {
            return Err(Error::Unsupported);
        }
        count += 1;
        budget += end + RECORD_HEADER;
        if count > PARSE_LIMIT || budget > SAVED_LEN {
            return Err(Error::Unsupported);
        }
        out.extend_from_slice(element);
        ies = &ies[end..];
    }
    Ok(out)
}

/// The Vendor Specific elements of a CONNECT element list, in canonical
/// installed form: what `brcmf_vif_set_mgmt_ie` keeps of `sme->ie` (the
/// standard elements — RSNE, RSNXE, FT — are programmed through their own
/// iovars or built by firmware, and the firmware-generated WPA/WMM vendor
/// elements are skipped as in [`parse`]). A vendor element the firmware
/// cannot express fails here, before any device write, rather than being
/// silently dropped from the Association Request.
pub(super) fn parse_assoc(mut ies: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let (mut count, mut budget) = (0usize, 0usize);
    while !ies.is_empty() {
        let [id, length, ..] = *ies else {
            return Err(Error::Malformed);
        };
        let end = 2 + usize::from(length);
        let element = ies.get(..end).ok_or(Error::Malformed)?;
        if id == VENDOR_SPECIFIC {
            if usize::from(length) < MIN_VENDOR_BODY {
                return Err(Error::Malformed);
            }
            if !(element[2..5] == [0x00, 0x50, 0xf2] && matches!(element[5], 1 | 2)) {
                count += 1;
                budget += end + RECORD_HEADER;
                if count > PARSE_LIMIT || budget > SAVED_LEN {
                    return Err(Error::Unsupported);
                }
                out.extend_from_slice(element);
            }
        }
        ies = &ies[end..];
    }
    Ok(out)
}

fn records(out: &mut Vec<u8>, command: &[u8; 4], flag: u32, mut ies: &[u8]) {
    while !ies.is_empty() {
        let end = 2 + usize::from(ies[1]); // Canonical from `parse`.
        out.extend_from_slice(command);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&flag.to_le_bytes());
        out.extend_from_slice(&ies[..end]);
        ies = &ies[end..];
    }
}

/// The `vndr_ie` iovar body replacing `installed` with `requested` under
/// `flag`, or `None` when firmware already carries exactly that set.
pub(super) fn update_flag(installed: &[u8], requested: &[u8], flag: u32) -> Option<Vec<u8>> {
    if installed == requested {
        return None;
    }
    let mut out = Vec::new();
    records(&mut out, b"del\0", flag, installed);
    records(&mut out, b"add\0", flag, requested);
    Some(out)
}

/// [`update_flag`] for the Probe Request set.
pub(super) fn update(installed: &[u8], requested: &[u8]) -> Option<Vec<u8>> {
    update_flag(installed, requested, PRBREQ_FLAG)
}
