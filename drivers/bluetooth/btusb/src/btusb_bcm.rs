// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Broadcom USB Bluetooth firmware setup (`BTUSB_BCM_PATCHRAM`:
//! BCM20702, BCM43142, BCM4335, BCM4354 and the other USB parts
//! Linux's `btbcm` patches).
//!
//! Broadcom controllers boot a ROM patcher: the host downloads a
//! `.hcd` patch file — a stream of HCI commands — into patch RAM
//! and the controller reboots into the patched firmware.
//!
//! Reference: Linux `drivers/bluetooth/btbcm.c`
//! (`btbcm_initialize`, `btbcm_patchram`, `btbcm_setup_patchram`,
//! GPL-2.0-or-later), consulted under NARF's GPL-2.0-or-later
//! licensing.
//!
//! Wire sequence (`btbcm_setup_patchram` on USB):
//! 1. HCI_Reset, then 100 ms (`btbcm_reset`).
//! 2. HCI Read Local Version. The lmp subversion names the chip
//!    through [`USB_SUBVER_TABLE`] (`bcm_usb_subver_table`).
//! 3. Read USB Product, HCI vendor opcode 0xFC5A, no parameters.
//!    The return parameters are `[status, vid LE16, pid LE16]`;
//!    the controller's own IDs form the file name postfix.
//! 4. The first file the registry provides of
//!    `brcm/<chip>-<vid>-<pid>.hcd` (when the chip is named) and
//!    `brcm/BCM-<vid>-<pid>.hcd` (see [`patch_names`]). With
//!    neither, setup ends and the controller runs its ROM firmware,
//!    as Linux does ("firmware Patch file not found").
//! 5. Download Minidriver, HCI vendor opcode 0xFC2E, then 50 ms.
//! 6. The `.hcd` records in file order: each record is
//!    `[opcode LE16, plen, params[plen]]` sent as one HCI
//!    command awaiting Command Complete. The final record is the
//!    Launch RAM command; no opcode is special-cased, exactly as
//!    in Linux. Then 250 ms.
//! 7. Re-initialize after the patch (`btbcm_finalize`): HCI_Reset
//!    and 100 ms again, then drain pending vendor events so the
//!    generic bring-up sees a clean event stream.
//!
//! A failed patch download is logged and the bind continues, as
//! Linux's `btbcm_initialize` does ("BCM: Patch failed"); the
//! re-initialize reset puts the controller back on its ROM
//! firmware. Transport failures before the patch (reset, version,
//! product reads) fail the bind, as they fail `hdev->setup`.
//!
//! Deliberate strictness delta vs Linux: a `.hcd` with 1-2
//! trailing bytes (a partial record header), or a record whose
//! parameters overrun the file, is rejected before any record is
//! sent; Linux ignores the tail, and sends the records before a
//! corrupt one. NARF skips the patch in both cases.
//!
//! The pure helpers (`parse_hcd`, `patch_names`,
//! `usb_product_from_return`) carry the fixtures; the async glue is
//! a thin loop over them.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_bluetooth::opcode as op;

use crate::btusb::{self, BtUsbError};
use crate::xhci::Xhci;

/// HCI vendor opcode: download minidriver.
const OP_DOWNLOAD_MINIDRIVER: u16 = 0xFC2E;
/// HCI vendor opcode: read the controller's USB vendor/product.
const OP_READ_USB_PRODUCT: u16 = 0xFC5A;
/// Delay after each HCI_Reset (`btbcm_reset`).
const RESET_DELAY_MS: u64 = 100;
/// Delay after the minidriver download completes.
const MINIDRIVER_DELAY_MS: u64 = 50;
/// Delay after the Launch RAM record completes.
const LAUNCH_RAM_DELAY_MS: u64 = 250;
/// `.hcd` record header: opcode LE16 + parameter length.
const HCD_RECORD_HDR_SIZE: usize = 3;

/// Registry prefix for Broadcom firmware names.
const BRCM_PREFIX: &str = "brcm";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum BcmError {
    /// A vendor command failed at the HCI layer.
    Transport(BtUsbError),
    /// The `.hcd` file failed structural validation.
    FirmwareInvalid,
    /// Read USB Product returned the wrong number of bytes.
    BadUsbProduct,
}

impl From<BtUsbError> for BcmError {
    fn from(e: BtUsbError) -> Self {
        BcmError::Transport(e)
    }
}

/// One `.hcd` record: an HCI command to send verbatim.
#[derive(Debug, PartialEq, Eq)]
struct HcdCommand<'a> {
    opcode: u16,
    params: &'a [u8],
}

/// Parse a `.hcd` patch file into its command records. A record
/// header or parameter block overrunning the file fails, as does
/// a trailing 1-2 byte partial header (strict vs Linux, which
/// ignores the tail).
fn parse_hcd(bytes: &[u8]) -> Result<Vec<HcdCommand<'_>>, BcmError> {
    let mut records = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        let hdr = bytes
            .get(pos..pos + HCD_RECORD_HDR_SIZE)
            .ok_or(BcmError::FirmwareInvalid)?;
        let opcode = u16::from_le_bytes([hdr[0], hdr[1]]);
        let plen = hdr[2] as usize;
        pos += HCD_RECORD_HDR_SIZE;
        let params = bytes
            .get(pos..pos + plen)
            .ok_or(BcmError::FirmwareInvalid)?;
        pos += plen;
        records.push(HcdCommand { opcode, params });
    }
    Ok(records)
}

/// Cooperative delay: yield until the deadline, mirroring the
/// MediaTek loader's helper.
async fn cooperative_delay_ms(ms: u64) {
    let deadline = narf_time::Deadline::after_ms(ms);
    while !deadline.expired() {
        narf_scheduler::yield_now().await;
    }
}

/// USB chip names by lmp subversion (`bcm_usb_subver_table`).
pub(crate) const USB_SUBVER_TABLE: &[(u16, &str)] = &[
    (0x2105, "BCM20703A1"), // 001.001.005
    (0x210b, "BCM43142A0"), // 001.001.011
    (0x2112, "BCM4314A0"),  // 001.001.018
    (0x2118, "BCM20702A0"), // 001.001.024
    (0x2126, "BCM4335A0"),  // 001.001.038
    (0x220e, "BCM20702A1"), // 001.002.014
    (0x230f, "BCM4356A2"),  // 001.003.015
    (0x4106, "BCM4335B0"),  // 002.001.006
    (0x410e, "BCM20702B0"), // 002.001.014
    (0x6109, "BCM4335C0"),  // 003.001.009
    (0x610c, "BCM4354"),    // 003.001.012
    (0x6607, "BCM4350C5"),  // 003.006.007
];

/// Patch file names to try for a controller, in Linux's order
/// (`btbcm_initialize` without a device-tree board name): the
/// chip-named file when the subversion names a chip, then the
/// generic `BCM` file. `vid`/`pid` are what the controller
/// reports through Read USB Product.
pub(crate) fn patch_names(lmp_subver: u16, vid: u16, pid: u16) -> Vec<String> {
    let mut names = Vec::with_capacity(2);
    if let Some((_, chip)) = USB_SUBVER_TABLE.iter().find(|(sub, _)| *sub == lmp_subver) {
        names.push(format!("{BRCM_PREFIX}/{chip}-{vid:04x}-{pid:04x}.hcd"));
    }
    names.push(format!("{BRCM_PREFIX}/BCM-{vid:04x}-{pid:04x}.hcd"));
    names
}

/// Decode Read USB Product's return parameters `[status, vid LE16,
/// pid LE16]` (`btbcm_read_usb_product` insists on exactly five
/// bytes; the status is already checked).
pub(crate) fn usb_product_from_return(ret: &[u8]) -> Result<(u16, u16), BcmError> {
    if ret.len() != 5 {
        return Err(BcmError::BadUsbProduct);
    }
    Ok((
        u16::from_le_bytes([ret[1], ret[2]]),
        u16::from_le_bytes([ret[3], ret[4]]),
    ))
}

/// What [`setup_broadcom`] did, for the bind log.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BcmSetup {
    /// The named patch was downloaded.
    Patched { patch: String },
    /// No patch file is provisioned; the controller runs its ROM
    /// firmware. `tried` lists the names looked up.
    NoPatch { tried: Vec<String> },
    /// The named patch was found but its download failed; the
    /// controller was reset back to its ROM firmware.
    PatchFailed { patch: String, error: BcmError },
}

async fn reset(xhci: &Xhci, slot_id: u8, interface: u8, event_dci: u8) -> Result<(), BcmError> {
    btusb::send_command_and_await_complete(xhci, slot_id, interface, event_dci, op::HCI_RESET, &[])
        .await?;
    cooperative_delay_ms(RESET_DELAY_MS).await;
    Ok(())
}

/// Download one parsed patch (`btbcm_patchram`).
async fn patchram(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
    patch: &[u8],
) -> Result<(), BcmError> {
    let records = parse_hcd(patch)?;
    btusb::send_command_and_await_complete(
        xhci,
        slot_id,
        interface,
        event_dci,
        OP_DOWNLOAD_MINIDRIVER,
        &[],
    )
    .await?;
    cooperative_delay_ms(MINIDRIVER_DELAY_MS).await;
    for record in &records {
        btusb::send_command_and_await_complete(
            xhci,
            slot_id,
            interface,
            event_dci,
            record.opcode,
            record.params,
        )
        .await?;
    }
    cooperative_delay_ms(LAUNCH_RAM_DELAY_MS).await;
    Ok(())
}

/// Run the Broadcom patchram setup for a just-configured USB
/// Bluetooth controller. On success the generic bring-up may
/// proceed, whether the controller now runs a patch or its ROM.
pub(crate) async fn setup_broadcom(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
) -> Result<BcmSetup, BcmError> {
    reset(xhci, slot_id, interface, event_dci).await?;
    let version = btusb::send_command_and_await_complete(
        xhci,
        slot_id,
        interface,
        event_dci,
        op::HCI_READ_LOCAL_VERSION,
        &[],
    )
    .await?;
    let lmp_subver = btusb::controller_info_from_version_return(&version)?.lmp_subversion;
    let product = btusb::send_command_and_await_complete(
        xhci,
        slot_id,
        interface,
        event_dci,
        OP_READ_USB_PRODUCT,
        &[],
    )
    .await?;
    let (vid, pid) = usb_product_from_return(&product)?;
    let names = patch_names(lmp_subver, vid, pid);
    let found = names.iter().find_map(|name| {
        let cap = btusb::firmware_cap(name)?;
        let view = narf_firmware::view_of(&cap).ok()?;
        Some((name.clone(), view.bytes.to_vec()))
    });
    let Some((patch, bytes)) = found else {
        btusb::drain_pending_events(xhci, slot_id, event_dci, 100).await;
        return Ok(BcmSetup::NoPatch { tried: names });
    };
    let outcome = match patchram(xhci, slot_id, interface, event_dci, &bytes).await {
        Ok(()) => BcmSetup::Patched { patch },
        Err(error) => {
            // The failed command may have left its completion
            // queued; clear it before the re-initialize reset.
            btusb::drain_pending_events(xhci, slot_id, event_dci, 100).await;
            BcmSetup::PatchFailed { patch, error }
        }
    };
    reset(xhci, slot_id, interface, event_dci).await?;
    btusb::drain_pending_events(xhci, slot_id, event_dci, 500).await;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn record(opcode: u16, params: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&opcode.to_le_bytes());
        out.push(params.len() as u8);
        out.extend_from_slice(params);
        out
    }

    #[test]
    fn parses_record_stream_byte_for_byte() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&record(0xFC2E, &[]));
        bytes.extend_from_slice(&record(0x0C03, &[0x01, 0x02, 0x03]));
        bytes.extend_from_slice(&record(0xFC4C, &[0xAA]));
        let records = parse_hcd(&bytes).unwrap();
        assert_eq!(
            records,
            vec![
                HcdCommand {
                    opcode: 0xFC2E,
                    params: &[]
                },
                HcdCommand {
                    opcode: 0x0C03,
                    params: &[0x01, 0x02, 0x03]
                },
                HcdCommand {
                    opcode: 0xFC4C,
                    params: &[0xAA]
                },
            ]
        );
    }

    #[test]
    fn rejects_truncated_record() {
        // Header claims 4 params, file carries 2.
        let mut bytes = record(0x0C03, &[0x01, 0x02]);
        bytes[2] = 4;
        assert_eq!(parse_hcd(&bytes), Err(BcmError::FirmwareInvalid));
    }

    #[test]
    fn rejects_trailing_partial_header() {
        let mut bytes = record(0x0C03, &[0x01]);
        bytes.extend_from_slice(&[0x4C, 0xFC]);
        assert_eq!(parse_hcd(&bytes), Err(BcmError::FirmwareInvalid));
    }

    #[test]
    fn empty_file_is_empty_stream() {
        assert_eq!(parse_hcd(&[]), Ok(Vec::new()));
    }
}
