// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MediaTek USB Bluetooth firmware setup (MT7663 / MT7668, MT7921 /
//! MT7922 / MT7925).
//!
//! MT792x controllers boot a ROM patcher: the host downloads the
//! `BT_RAM_CODE_MT*_hdr.bin` image section by section with WMT
//! (Wireless Management Task) commands riding HCI vendor opcode
//! 0xFC6F, and the ROM applies each section to RAM. Only after the
//! download does the controller answer normal HCI.
//!
//! Reference: Linux v6.18 `drivers/bluetooth/btmtk.c`
//! (`btmtk_setup_firmware_79xx`, `btmtk_usb_setup`,
//! `btmtk_setup_firmware`, `btmtk_usb_hci_wmt_sync`,
//! `btmtk_usb_func_query`, `btmtk_usb_reg_read`) and
//! `drivers/bluetooth/btmtk.h`, GPL-2.0 / ISC, consulted under NARF's
//! GPL-2.0-or-later licensing.
//!
//! Image layout (all LE):
//! - bytes 0..32 — patch header region: `datetime[16]`,
//!   `platform[4]`, `hwver u16`, `swver u16`, `magicnum u32`.
//! - bytes 32..96 — global descriptor: `patch_ver`, `sub_sys`,
//!   `feature_opt`, `section_num` (u32 each; `section_num` at +12).
//! - bytes 96.. — one 64-byte section map per section:
//!   `sectype u32`, `secoffset u32`, `secsize u32`, then the
//!   `bin_info_spec` union whose `dlAddr` / `dlsize` sit at +12 /
//!   +16 within the map.
//!
//! Download per section with `dlsize > 0` (Linux's exact state
//! machine):
//! 1. Send the section-map tail as one WMT PATCH_DWNLD command
//!    (flag 0): payload = `[0x00] ++ section_map[12..64]` (the 0
//!    selects legacy download mode). The WMT event's flag byte
//!    answers the raw patch state: 0 UNDONE → proceed, 1 PROGRESS →
//!    wait 100 ms and ask again (≤ 20 attempts), 2 DONE → the
//!    section is already applied, skip it; anything else fails.
//! 2. Send the section body from `image[secoffset..+dlsize]` in
//!    ≤ 250-byte WMT PATCH_DWNLD chunks: flag 1 on the first chunk,
//!    2 on middle chunks, 3 on the last.
//!
//! WMT framing: HCI command parameters are
//! `[dir=0x01, op, dlen u16 LE (= 1 + data len), flag, data...]`.
//! USB WMT replies use the vendor control pipe (IN request 1, value 48),
//! not the ordinary interrupt endpoint. Raw patch flags 0/1/2 mean
//! UNDONE/PROGRESS/DONE. After patch download, reset the USB endpoint
//! options and enable the Bluetooth protocol with WMT FUNC_CTRL before
//! generic HCI commands. Chip and ROM identity come from vendor register
//! reads, rather than being inferred solely from a USB product alias.
//!
//! MT7663 and MT7668 (the Bluetooth half of the MT7615E, MT7663 and
//! MT7668 Wi-Fi combos) predate the RAM-code format: Linux
//! `btmtk_usb_setup` asks the ROM by WMT SEMAPHORE whether a patch is
//! already in, and if not powers on data RAM (FUNC_CTRL flag 3),
//! sends `mediatek/mt76[63|68]pr2h.bin` past its 30-byte header as
//! ≤ 250-byte PATCH_DWNLD chunks (flag 1 first, 2 middle, 3 last) and
//! activates it with WMT RST flag 4. It then polls FUNC_CTRL flag 4
//! until the function is no longer starting (status 0x420), enables
//! it unless it is already on (0x404), and sets the low-power mode with
//! HCI vendor command 0xFC7A. MT7663 identifies itself in register
//! 0x80000008, read before the chip-id register.
//!
//! The pure helpers (`parse_ram_code`, `section_chunks`,
//! `legacy_chunks`, `wmt_params`, `parse_wmt_event`, `patch_action`)
//! carry the
//! conversation fixtures; the async glue is a thin loop over them.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use core::future::Future;
use narf_bluetooth::hci::{Command, Event};

use crate::btusb::{self, BtUsbError};
use crate::xhci::Xhci;

/// HCI opcode carrying WMT commands.
const OP_WMT: u16 = 0xFC6F;
/// HCI event code carrying WMT events.
const EVT_WMT: u8 = 0xE4;
/// WMT op: patch download.
const WMT_PATCH_DWNLD: u8 = 0x01;
/// WMT op: reset, activating a downloaded legacy patch (flag 4).
const WMT_RST: u8 = 0x07;
/// WMT op: semaphore; flag 1 asks whether a legacy patch is in.
const WMT_SEMAPHORE: u8 = 0x17;
/// Legacy patch file header skipped before the download.
const LEGACY_PATCH_HEADER: usize = 30;
/// FUNC_CTRL query status: the Bluetooth function is on.
const FUNC_ON_DONE: u16 = 0x404;
/// FUNC_CTRL query status: the function is still starting.
const FUNC_ON_PROGRESS: u16 = 0x420;
/// FUNC_CTRL query polls while starting: every 2 ms for up to 5 s
/// (Linux `readx_poll_timeout(..., 2000, 5000000)`). The count is a
/// backstop for the deadline.
const FUNC_QUERY_POLLS: usize = 2_500;
const FUNC_QUERY_WAIT_MS: u64 = 5_000;
/// HCI vendor command setting the legacy parts' low-power mode.
const OP_TCI_SLEEP: u16 = 0xFC7A;
/// `struct btmtk_tci_sleep`: mode 5, duration and host duration 0x640
/// (LE), no host wakeup pin, no time compensation.
const TCI_SLEEP_PARAMS: [u8; 7] = [0x05, 0x40, 0x06, 0x40, 0x06, 0x00, 0x00];
/// WMT direction byte for host → device commands.
const WMT_DIR_COMMAND: u8 = 0x01;
/// WMT direction byte for device → host events.
const WMT_DIR_EVENT: u8 = 0x02;

/// Patch header region size.
const PATCH_HEADER_SIZE: usize = 32;
/// Global descriptor size.
const GLOBAL_DESC_SIZE: usize = 64;
/// Section map size.
const SECTION_MAP_SIZE: usize = 64;
/// Offset of `bin_info_spec` inside a section map.
const SEC_MAP_SPEC_OFFSET: usize = 12;
/// Max data bytes per WMT PATCH_DWNLD chunk.
const CHUNK_MAX: usize = 250;
/// Section-map probe retries while the ROM reports PROGRESS.
const PROBE_RETRIES: usize = 20;

/// Patch states reported in the WMT event flag byte
/// (`btmtk.h` BTMTK_WMT_PATCH_*).
const PATCH_UNDONE: u8 = 0;
const PATCH_PROGRESS: u8 = 1;
const PATCH_DONE: u8 = 2;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum MtkError {
    /// A vendor command failed at the HCI layer.
    Transport(BtUsbError),
    /// USB product ID is not a MediaTek part this loader knows.
    UnsupportedDevice,
    /// No provisioned firmware image (RAM code or legacy patch) for
    /// this controller.
    FirmwareUnavailable,
    /// The RAM-code image failed structural validation.
    FirmwareInvalid,
    /// The WMT event did not match the command sent.
    WmtEvent,
    /// The ROM reported an unexpected patch state.
    PatchStatus(u8),
}

impl From<BtUsbError> for MtkError {
    fn from(e: BtUsbError) -> Self {
        MtkError::Transport(e)
    }
}

/// What to do with a section after its probe answer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PatchAction {
    /// State UNDONE: download the section body.
    Download,
    /// State PROGRESS: wait and probe again.
    Retry,
    /// State DONE: already applied, skip the body.
    Skip,
    /// Any other state: fail the setup.
    Fail,
}

pub(crate) fn patch_action(status: u8) -> PatchAction {
    match status {
        PATCH_UNDONE => PatchAction::Download,
        PATCH_PROGRESS => PatchAction::Retry,
        PATCH_DONE => PatchAction::Skip,
        _ => PatchAction::Fail,
    }
}

/// One downloadable section of a RAM-code image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MtkSection {
    /// Offset of the section body in the image.
    pub offset: u32,
    /// Download size (bytes) — the section is skipped when 0.
    pub dl_size: u32,
    /// Probe payload: `[0x00] ++ section_map[12..64]`.
    pub probe: [u8; 53],
}

/// A parsed RAM-code image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MtkImage {
    pub hw_ver: u16,
    pub sw_ver: u16,
    pub sections: Vec<MtkSection>,
}

/// Parse and structurally validate a `BT_RAM_CODE_MT*_hdr.bin` image.
pub(crate) fn parse_ram_code(image: &[u8]) -> Result<MtkImage, MtkError> {
    if image.len() < PATCH_HEADER_SIZE + GLOBAL_DESC_SIZE {
        return Err(MtkError::FirmwareInvalid);
    }
    let le16 = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]);
    let le32 = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let hw_ver = le16(&image[20..22]);
    let sw_ver = le16(&image[22..24]);
    let section_num = le32(&image[PATCH_HEADER_SIZE + 12..PATCH_HEADER_SIZE + 16]) as usize;
    if section_num > 64 {
        return Err(MtkError::FirmwareInvalid);
    }
    let maps_end = PATCH_HEADER_SIZE + GLOBAL_DESC_SIZE + SECTION_MAP_SIZE * section_num;
    if image.len() < maps_end {
        return Err(MtkError::FirmwareInvalid);
    }
    let mut sections = Vec::with_capacity(section_num);
    for i in 0..section_num {
        let base = PATCH_HEADER_SIZE + GLOBAL_DESC_SIZE + SECTION_MAP_SIZE * i;
        let offset = le32(&image[base + 4..base + 8]);
        let dl_size = le32(&image[base + SEC_MAP_SPEC_OFFSET + 4..base + SEC_MAP_SPEC_OFFSET + 8]);
        if dl_size > 0 && offset as usize + dl_size as usize > image.len() {
            return Err(MtkError::FirmwareInvalid);
        }
        let mut probe = [0u8; 53];
        probe[1..53].copy_from_slice(&image[base + SEC_MAP_SPEC_OFFSET..base + SECTION_MAP_SIZE]);
        sections.push(MtkSection {
            offset,
            dl_size,
            probe,
        });
    }
    Ok(MtkImage {
        hw_ver,
        sw_ver,
        sections,
    })
}

/// Split a section body into WMT chunks with their flags: 1 = first,
/// 2 = middle, 3 = last. A single-chunk section is flag 1 (the first
/// flag wins, exactly as in Linux's loop).
pub(crate) fn section_chunks<'a>(image: &'a [u8], section: &MtkSection) -> Vec<(u8, &'a [u8])> {
    let start = section.offset as usize;
    let end = start + section.dl_size as usize;
    let body = &image[start..end];
    let mut out = Vec::new();
    let mut pos = 0;
    let mut first = true;
    while pos < body.len() {
        let n = core::cmp::min(CHUNK_MAX, body.len() - pos);
        let flag = if first {
            1
        } else if pos + n >= body.len() {
            3
        } else {
            2
        };
        out.push((flag, &body[pos..pos + n]));
        first = false;
        pos += n;
    }
    out
}

/// Build the HCI command parameters for one WMT command.
pub(crate) fn wmt_params(op: u8, flag: u8, data: &[u8]) -> Vec<u8> {
    let dlen = (1 + data.len()) as u16;
    let mut out = Vec::with_capacity(5 + data.len());
    out.push(WMT_DIR_COMMAND);
    out.push(op);
    out.extend_from_slice(&dlen.to_le_bytes());
    out.push(flag);
    out.extend_from_slice(data);
    out
}

/// Parse a WMT event's parameters into `(op, flag)`.
pub(crate) fn parse_wmt_event(params: &[u8]) -> Option<(u8, u8)> {
    if params.len() < 5
        || params[0] != WMT_DIR_EVENT
        || usize::from(u16::from_le_bytes([params[2], params[3]])) + 4 != params.len()
    {
        return None;
    }
    Some((params[1], params[4]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UsbRequest {
    pub rt: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
}
const WMT_REPLY: UsbRequest = UsbRequest {
    rt: 0xc0,
    request: 1,
    value: 48,
    index: 0,
};
const HCI_COMMAND: UsbRequest = UsbRequest {
    rt: 0x20,
    request: 0,
    value: 0,
    index: 0,
};
const WMT_FUNC_CTRL: u8 = 6;
const EP_RST_OPT: u32 = 0x74011890;

/// Native transfers and the conversation fixture run the same setup protocol.
pub(crate) trait MtkUsb: Sync {
    fn control_in<'a>(
        &'a self,
        request: UsbRequest,
        out: &'a mut [u8],
    ) -> impl Future<Output = Result<usize, MtkError>> + Send + 'a;
    fn control_out<'a>(
        &'a self,
        request: UsbRequest,
        data: &'a [u8],
    ) -> impl Future<Output = Result<usize, MtkError>> + Send + 'a;
    fn delay_us(&self, us: u64) -> impl Future<Output = ()> + Send;
}
struct NativeUsb<'a> {
    xhci: &'a Xhci,
    slot: u8,
    generation: u64,
    interface: u8,
}
impl MtkUsb for NativeUsb<'_> {
    async fn control_in<'a>(
        &'a self,
        request: UsbRequest,
        out: &'a mut [u8],
    ) -> Result<usize, MtkError> {
        self.xhci
            .control_in_generation(
                self.slot,
                self.generation,
                request.rt,
                request.request,
                request.value,
                request.index,
                out,
            )
            .await
            .map_err(|_| MtkError::Transport(BtUsbError::CommandTransfer))
    }
    async fn control_out<'a>(
        &'a self,
        mut request: UsbRequest,
        data: &'a [u8],
    ) -> Result<usize, MtkError> {
        if request == HCI_COMMAND {
            request.index = u16::from(self.interface);
        }
        self.xhci
            .control_out_generation(
                self.slot,
                self.generation,
                request.rt,
                request.request,
                request.value,
                request.index,
                data,
            )
            .await
            .map_err(|_| MtkError::Transport(BtUsbError::CommandTransfer))
    }
    async fn delay_us(&self, us: u64) {
        let deadline = narf_time::Deadline::after_us(us);
        while !deadline.expired() {
            narf_scheduler::yield_now().await;
        }
    }
}

/// Send one WMT command and return the flag byte of its event.
async fn wmt_sync(io: &impl MtkUsb, op: u8, flag: u8, data: &[u8]) -> Result<u8, MtkError> {
    let params = wmt_event(io, op, flag, data).await?;
    Ok(params[4])
}

/// Send one WMT command and return its WMT event's parameters,
/// `[dir, op, dlen LE16, flag, ...]`. USB WMT replies arrive over EP0.
/// Empty replies are normal while the ROM prepares an event; Linux
/// waits 500us before resubmitting this request.
async fn wmt_event(io: &impl MtkUsb, op: u8, flag: u8, data: &[u8]) -> Result<Vec<u8>, MtkError> {
    if data.len() > CHUNK_MAX {
        return Err(MtkError::WmtEvent);
    }
    let command = Command::with_params(OP_WMT, &wmt_params(op, flag, data)).encode();
    if io.control_out(HCI_COMMAND, &command).await? != command.len() {
        return Err(MtkError::Transport(BtUsbError::CommandTransfer));
    }
    let deadline = narf_time::Deadline::after_ms(5_500);
    loop {
        let mut raw = [0u8; 64];
        // A reply poll whose status stage NAKs past the xHCI stage
        // bound (250 ms, far below Linux's 5000 ms USB_CTRL_GET_TIMEOUT)
        // is the same "ROM has not answered yet" as an empty reply:
        // re-issue the idempotent IN poll until this loop's own
        // deadline instead of failing setup on the first slow stage
        // (#2406). The command OUT above is not retried — its data
        // stage may already have executed.
        let len = match io.control_in(WMT_REPLY, &mut raw).await {
            Ok(len) => len,
            Err(MtkError::Transport(BtUsbError::CommandTransfer)) => {
                if deadline.expired() {
                    return Err(MtkError::Transport(BtUsbError::EventTimeout));
                }
                io.delay_us(500).await;
                continue;
            }
            Err(error) => return Err(error),
        };
        if len > raw.len() {
            return Err(MtkError::WmtEvent);
        }
        if len != 0 {
            let event = Event::decode(&raw[..len]).ok_or(MtkError::WmtEvent)?;
            if event.code != EVT_WMT {
                return Err(MtkError::WmtEvent);
            }
            let (event_op, _flag) = parse_wmt_event(&event.params).ok_or(MtkError::WmtEvent)?;
            if event_op != op {
                return Err(MtkError::WmtEvent);
            }
            return Ok(event.params);
        }
        if deadline.expired() {
            return Err(MtkError::Transport(BtUsbError::EventTimeout));
        }
        io.delay_us(500).await;
    }
}

fn device_id(product_id: u16) -> Option<u16> {
    // 2026-12-14: leave OEM 3563 to the register check (Linux v6.16
    // drivers/bluetooth/btusb.c lists it under MT7921, not MT7922).
    // https://github.com/torvalds/linux/blob/v6.16/drivers/bluetooth/btmtk.c
    match product_id {
        0x7961 => Some(0x7961),
        0x0616 | 0x7922 => Some(0x7922),
        0x3604 => Some(0x7925),
        _ => None,
    }
}
fn read_request(reg: u32) -> UsbRequest {
    UsbRequest {
        rt: 0xc0,
        request: 0x63,
        value: (reg >> 16) as u16,
        index: reg as u16,
    }
}
async fn read_register(io: &impl MtkUsb, reg: u32) -> Result<u32, MtkError> {
    let mut bytes = [0u8; 4];
    if io.control_in(read_request(reg), &mut bytes).await? != 4 {
        return Err(MtkError::WmtEvent);
    }
    Ok(u32::from_le_bytes(bytes))
}
pub(crate) fn firmware_name(chip: u32, version: u32, flavor: u32) -> Result<String, MtkError> {
    if !matches!(chip, 0x7922 | 0x7925 | 0x7961) {
        return Err(MtkError::UnsupportedDevice);
    }
    if chip == 0x7925 {
        return Ok(format!(
            "mediatek/mt7925/BT_RAM_CODE_MT7925_1_{:x}_hdr.bin",
            (version & 0xff) + 1
        ));
    }
    Ok(format!(
        "mediatek/BT_RAM_CODE_MT{chip:04x}_{}_{:x}_hdr.bin",
        if chip == 0x7961 && flavor & 0x80 != 0 {
            "1a"
        } else {
            "1"
        },
        (version & 0xff) + 1
    ))
}
/// The firmware a controller takes, by format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MtkFirmware {
    /// MT7663 / MT7668: a legacy patch file for `legacy_setup`.
    Legacy(&'static str),
    /// MT792x: a sectioned RAM-code image for `download_and_enable`.
    RamCode(String),
}

/// Legacy patch file for a chip id, Linux `FIRMWARE_MT7663` /
/// `FIRMWARE_MT7668`.
pub(crate) fn legacy_firmware(chip: u32) -> Option<&'static str> {
    match chip {
        0x7663 => Some("mediatek/mt7663pr2h.bin"),
        0x7668 => Some("mediatek/mt7668pr2h.bin"),
        _ => None,
    }
}

pub(crate) async fn read_identity(io: &impl MtkUsb, product: u16) -> Result<MtkFirmware, MtkError> {
    // Linux btmtk trusts the chip-id register (0x70010200), not the
    // USB PID: OEM MT7922 modules enumerate under module-vendor PIDs
    // (issue #3748). A PID we know pins the expected chip (a mismatch
    // is a misbound device); an unknown PID is accepted only when the
    // register reports a chip this loader supports. MT7663 answers in
    // 0x80000008 instead, which Linux reads first.
    let expected = device_id(product).map(u32::from);
    let mut chip = read_register(io, 0x80000008).await?;
    if chip != 0x7663 {
        chip = read_register(io, 0x70010200).await?;
    }
    if expected.is_none() && !matches!(chip, 0x7663 | 0x7668 | 0x7922 | 0x7925 | 0x7961) {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  btusb-mtk: unsupported chip id {chip:#x} for product {product:#06x}"
        );
        return Err(MtkError::UnsupportedDevice);
    }
    if let Some(expected) = expected.filter(|&expected| chip != expected) {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  btusb-mtk: chip id {chip:#x} != expected {expected:#x}"
        );
        return Err(MtkError::UnsupportedDevice);
    }
    if let Some(name) = legacy_firmware(chip) {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  btusb-mtk: chip {chip:#x} -> {name}"
        );
        return Ok(MtkFirmware::Legacy(name));
    }
    let version = read_register(io, 0x80021004).await?;
    let flavor = read_register(io, 0x70010020).await?;
    let name = firmware_name(chip, version, flavor)?;
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  btusb-mtk: chip {chip:#x} ver {version:#x} flavor {flavor:#x} -> {name}"
        );
    }
    Ok(MtkFirmware::RamCode(name))
}

/// Split a legacy patch body (the file past its 30-byte header) into
/// WMT PATCH_DWNLD chunks with Linux `btmtk_setup_firmware`'s flags:
/// 3 on the last chunk, 2 on the others after the first, 1 on the
/// first — so a single-chunk patch is flag 3.
pub(crate) fn legacy_chunks(body: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let n = core::cmp::min(CHUNK_MAX, body.len() - pos);
        let flag = if pos + n >= body.len() {
            3
        } else if pos > 0 {
            2
        } else {
            1
        };
        out.push((flag, &body[pos..pos + n]));
        pos += n;
    }
    out
}

/// The legacy (MT7663 / MT7668) setup over WMT, up to and including
/// enabling the Bluetooth function (`btmtk_usb_setup`'s legacy arm).
/// `patch` is the firmware file, needed only when the ROM reports no
/// patch yet.
pub(crate) async fn legacy_setup(io: &impl MtkUsb, patch: Option<&[u8]>) -> Result<(), MtkError> {
    // SEMAPHORE flag 2 is "patch not downloaded" (the patch states
    // are inverted for this op).
    if wmt_sync(io, WMT_SEMAPHORE, 1, &[]).await? == 2 {
        let file = patch.ok_or(MtkError::FirmwareUnavailable)?;
        if file.len() < LEGACY_PATCH_HEADER {
            return Err(MtkError::FirmwareInvalid);
        }
        // Power on the data RAM the patch relies on.
        wmt_sync(io, WMT_FUNC_CTRL, 3, &[1]).await?;
        for (flag, chunk) in legacy_chunks(&file[LEGACY_PATCH_HEADER..]) {
            wmt_sync(io, WMT_PATCH_DWNLD, flag, chunk).await?;
        }
        wmt_sync(io, WMT_RST, 4, &[]).await?;
        // Linux waits 10-12 ms for the activation.
        io.delay_us(12_000).await;
    }

    // Wait while the function is starting, then turn it on unless it
    // already is. `struct btmtk_hci_wmt_evt_funcc` carries a BE16
    // status after the WMT header.
    let mut status = FUNC_ON_PROGRESS;
    let deadline = narf_time::Deadline::after_ms(FUNC_QUERY_WAIT_MS);
    for poll in 0..FUNC_QUERY_POLLS {
        let event = wmt_event(io, WMT_FUNC_CTRL, 4, &[0]).await?;
        status = match event.get(5..7) {
            Some(bytes) => u16::from_be_bytes([bytes[0], bytes[1]]),
            None => 0,
        };
        if status != FUNC_ON_PROGRESS || deadline.expired() {
            break;
        }
        if poll + 1 < FUNC_QUERY_POLLS {
            io.delay_us(2_000).await;
        }
    }
    if status == FUNC_ON_PROGRESS {
        return Err(MtkError::Transport(BtUsbError::EventTimeout));
    }
    if status != FUNC_ON_DONE {
        wmt_sync(io, WMT_FUNC_CTRL, 0, &[1]).await?;
    }
    Ok(())
}

pub(crate) async fn download_and_enable(io: &impl MtkUsb, image: &[u8]) -> Result<(), MtkError> {
    let parsed = parse_ram_code(image)?;
    for section in &parsed.sections {
        if section.dl_size == 0 {
            continue;
        }
        let mut tries = PROBE_RETRIES;
        let download = loop {
            let status = wmt_sync(io, WMT_PATCH_DWNLD, 0, &section.probe).await?;
            match patch_action(status) {
                PatchAction::Download => break true,
                PatchAction::Skip => break false,
                PatchAction::Retry => {
                    tries -= 1;
                    if tries == 0 {
                        return Err(MtkError::PatchStatus(status));
                    }
                    io.delay_us(100_000).await;
                }
                PatchAction::Fail => return Err(MtkError::PatchStatus(status)),
            }
        };
        if !download {
            continue;
        }
        for (flag, chunk) in section_chunks(image, section) {
            wmt_sync(io, WMT_PATCH_DWNLD, flag, chunk).await?;
        }
    }
    let request = UsbRequest {
        rt: 0x5e,
        request: 2,
        value: (EP_RST_OPT >> 16) as u16,
        index: EP_RST_OPT as u16,
    };
    if io
        .control_out(request, &0x00010001u32.to_le_bytes())
        .await?
        != 4
    {
        return Err(MtkError::Transport(BtUsbError::CommandTransfer));
    }
    wmt_sync(io, WMT_FUNC_CTRL, 0, &[1]).await?;
    Ok(())
}

/// Run the MediaTek firmware setup for a just-configured USB
/// Bluetooth controller. On success the RAM code is applied and the
/// generic bring-up may proceed.
pub(crate) async fn setup_mediatek(
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
    product_id: u16,
) -> Result<(), MtkError> {
    let generation = xhci
        .device_generation(slot_id)
        .ok_or(MtkError::Transport(BtUsbError::CommandTransfer))?;
    let io = NativeUsb {
        xhci,
        slot: slot_id,
        generation,
        interface,
    };
    // Name the failing phase: the transport error alone does not say
    // which setup step timed out (#2406).
    let firmware = read_identity(&io, product_id).await.inspect_err(|error| {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  btusb-mtk: identity phase failed: {error:?}"
        );
    })?;
    let name = match firmware {
        MtkFirmware::Legacy(name) => {
            return setup_legacy(&io, name, xhci, slot_id, interface, event_dci).await;
        }
        MtkFirmware::RamCode(name) => name,
    };
    let cap = btusb::firmware_cap(&name)
        .or_else(|| {
            if product_id == 0x3604 || name.contains("7925") {
                btusb::firmware_cap("mediatek/mt7925/BT_RAM_CODE_MT7925_1_1_hdr.bin")
            } else {
                None
            }
        })
        .ok_or_else(|| {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  btusb-mtk: firmware '{}' not found in registry",
                name
            );
            MtkError::FirmwareUnavailable
        })?;
    let view = narf_firmware::view_of(&cap).map_err(|_| MtkError::FirmwareUnavailable)?;
    download_and_enable(&io, view.bytes)
        .await
        .inspect_err(|error| {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  btusb-mtk: download/enable phase failed: {error:?}"
            );
        })?;
    // WMT status/complete events may also be queued on the ordinary event
    // endpoint. Consume them before the generic HCI Reset conversation.
    btusb::drain_pending_events(xhci, slot_id, event_dci, 50).await;
    Ok(())
}

/// MT7663 / MT7668: patch over WMT if the ROM has none, enable the
/// function, then set the low-power mode with an ordinary HCI command.
async fn setup_legacy(
    io: &NativeUsb<'_>,
    name: &str,
    xhci: &Xhci,
    slot_id: u8,
    interface: u8,
    event_dci: u8,
) -> Result<(), MtkError> {
    // The patch is only needed when the ROM has none, so a file that
    // cannot be opened is reported only then (as `request_firmware`
    // is only reached then in Linux).
    let cap = btusb::firmware_cap(name);
    let view = cap
        .as_ref()
        .and_then(|cap| narf_firmware::view_of(cap).ok());
    legacy_setup(io, view.as_ref().map(|view| view.bytes))
        .await
        .inspect_err(|error| {
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "  btusb-mtk: legacy patch/enable phase failed ({name}): {error:?}"
            );
        })?;
    btusb::drain_pending_events(xhci, slot_id, event_dci, 50).await;
    btusb::send_command_and_await_complete(
        xhci,
        slot_id,
        interface,
        event_dci,
        OP_TCI_SLEEP,
        &TCI_SLEEP_PARAMS,
    )
    .await
    .inspect_err(|error| {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "  btusb-mtk: low-power setting phase failed: {error:?}"
        );
    })?;
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "btusb_mtk_tests.rs"]
mod conversations;

#[cfg(test)]
mod unit {
    use super::*;

    fn synthetic_image() -> alloc::vec::Vec<u8> {
        // One section: body at offset 200, dl_size 600.
        let mut image = alloc::vec![0u8; 800];
        image[20..22].copy_from_slice(&0x7961u16.to_le_bytes());
        image[22..24].copy_from_slice(&0x0102u16.to_le_bytes());
        // Global descriptor: section_num at +12.
        image[44..48].copy_from_slice(&1u32.to_le_bytes());
        // Section map at 96: pattern first (the probe copies it
        // verbatim), then the fields parse_ram_code reads.
        for (i, b) in image[108..160].iter_mut().enumerate() {
            *b = (i as u8) ^ 0xA5;
        }
        // secoffset at +4, dlsize at +16.
        image[100..104].copy_from_slice(&200u32.to_le_bytes());
        image[112..116].copy_from_slice(&600u32.to_le_bytes());
        image
    }

    #[test]
    fn parse_ram_code_reads_header_and_section() {
        let image = synthetic_image();
        let parsed = parse_ram_code(&image).unwrap();
        assert_eq!(parsed.hw_ver, 0x7961);
        assert_eq!(parsed.sw_ver, 0x0102);
        assert_eq!(parsed.sections.len(), 1);
        let section = &parsed.sections[0];
        assert_eq!(section.offset, 200);
        assert_eq!(section.dl_size, 600);
        assert_eq!(section.probe[0], 0);
        assert_eq!(&section.probe[1..53], &image[108..160]);
    }

    #[test]
    fn parse_ram_code_rejects_truncated_section() {
        let mut image = synthetic_image();
        image[112..116].copy_from_slice(&10_000u32.to_le_bytes());
        assert_eq!(parse_ram_code(&image), Err(MtkError::FirmwareInvalid));
    }

    #[test]
    fn section_chunks_flag_progression() {
        let image = synthetic_image();
        let parsed = parse_ram_code(&image).unwrap();
        let chunks = section_chunks(&image, &parsed.sections[0]);
        let flags: alloc::vec::Vec<u8> = chunks.iter().map(|(f, _)| *f).collect();
        let sizes: alloc::vec::Vec<usize> = chunks.iter().map(|(_, c)| c.len()).collect();
        assert_eq!(flags, [1, 2, 3]);
        assert_eq!(sizes, [250, 250, 100]);
    }

    #[test]
    fn wmt_framing_and_event_parse() {
        let params = wmt_params(WMT_PATCH_DWNLD, 3, &[0xAA; 10]);
        assert_eq!(params[0], 0x01);
        assert_eq!(params[1], WMT_PATCH_DWNLD);
        assert_eq!(u16::from_le_bytes([params[2], params[3]]), 11);
        assert_eq!(params[4], 3);
        let event_params = [0x02, WMT_PATCH_DWNLD, 0x01, 0x00, PATCH_PROGRESS];
        assert_eq!(
            parse_wmt_event(&event_params),
            Some((WMT_PATCH_DWNLD, PATCH_PROGRESS))
        );
        assert_eq!(patch_action(PATCH_UNDONE), PatchAction::Download);
        assert_eq!(patch_action(PATCH_PROGRESS), PatchAction::Retry);
        assert_eq!(patch_action(PATCH_DONE), PatchAction::Skip);
        assert_eq!(patch_action(0x7F), PatchAction::Fail);
    }
}
