// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wire conversations for the same USB WMT path used by native setup.
use super::*;
use alloc::{collections::VecDeque, vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

struct Replay {
    reads: IrqSafeSpinLock<VecDeque<(UsbRequest, Vec<u8>)>>,
    writes: IrqSafeSpinLock<Vec<(UsbRequest, Vec<u8>)>>,
    delays: IrqSafeSpinLock<Vec<u64>>,
    /// Leading `control_in` calls that fail as a stage timeout does.
    read_failures: IrqSafeSpinLock<usize>,
}
impl Replay {
    fn new(reads: Vec<(UsbRequest, Vec<u8>)>) -> Self {
        Self {
            reads: IrqSafeSpinLock::new(reads.into()),
            writes: IrqSafeSpinLock::new(Vec::new()),
            delays: IrqSafeSpinLock::new(Vec::new()),
            read_failures: IrqSafeSpinLock::new(0),
        }
    }
}
impl MtkUsb for Replay {
    async fn control_in<'a>(
        &'a self,
        request: UsbRequest,
        out: &'a mut [u8],
    ) -> Result<usize, MtkError> {
        {
            let mut failures = self.read_failures.lock();
            if *failures > 0 {
                *failures -= 1;
                return Err(MtkError::Transport(BtUsbError::CommandTransfer));
            }
        }
        let (expected, bytes) = self.reads.lock().pop_front().ok_or(MtkError::WmtEvent)?;
        if request != expected || bytes.len() > out.len() {
            return Err(MtkError::WmtEvent);
        }
        out[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
    async fn control_out<'a>(
        &'a self,
        request: UsbRequest,
        data: &'a [u8],
    ) -> Result<usize, MtkError> {
        self.writes.lock().push((request, data.to_vec()));
        Ok(data.len())
    }
    async fn delay_us(&self, us: u64) {
        self.delays.lock().push(us);
    }
}
fn response(op: u8, flag: u8) -> (UsbRequest, Vec<u8>) {
    // HCI event length5, WMT length1 (the flag), not total header size5.
    (WMT_REPLY, vec![0xe4, 5, 2, op, 1, 0, flag])
}
fn image() -> Vec<u8> {
    let mut image = vec![0; 800];
    image[44..48].copy_from_slice(&1u32.to_le_bytes());
    image[100..104].copy_from_slice(&200u32.to_le_bytes());
    image[112..116].copy_from_slice(&600u32.to_le_bytes());
    image[200..].fill(0xaa);
    image
}
fn smoke_mtk_usb_alias_identity_and_firmware() -> TestResult {
    use narf_bluetooth::btusb_quirks::{identify, Quirk};
    if identify(0x0e8d, 0x0616) != Some(Quirk::MediaTek) {
        return TestResult::Fail("0616 alias bypassed MediaTek firmware setup");
    }
    let reads = vec![
        (read_request(0x80000008), 0u32.to_le_bytes().to_vec()),
        (read_request(0x70010200), 0x7922u32.to_le_bytes().to_vec()),
        (read_request(0x80021004), 0u32.to_le_bytes().to_vec()),
        (read_request(0x70010020), 0u32.to_le_bytes().to_vec()),
    ];
    let io = Replay::new(reads);
    if narf_scheduler::block_on_spin(read_identity(&io, 0x0616))
        != Ok(MtkFirmware::RamCode(
            "mediatek/BT_RAM_CODE_MT7922_1_1_hdr.bin".into(),
        ))
        || !io.reads.lock().is_empty()
    {
        return TestResult::Fail("USB ROM identity did not select the MT7922 firmware");
    }
    let io = Replay::new(vec![
        (read_request(0x80000008), 0u32.to_le_bytes().to_vec()),
        (read_request(0x70010200), 0x7961u32.to_le_bytes().to_vec()),
    ]);
    if narf_scheduler::block_on_spin(read_identity(&io, 0x0616)) != Err(MtkError::UnsupportedDevice)
        || !io.writes.lock().is_empty()
    {
        return TestResult::Fail("USB alias accepted the wrong chip before firmware access");
    }
    if firmware_name(0x7961, 1, 0x80).as_deref() != Ok("mediatek/BT_RAM_CODE_MT7961_1a_2_hdr.bin")
        || firmware_name(0x7922, 0, 0x80).as_deref()
            != Ok("mediatek/BT_RAM_CODE_MT7922_1_1_hdr.bin")
    {
        return TestResult::Fail("ROM version/flavor suffix wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb/mediatek",
    smoke_mtk_usb_alias_identity_and_firmware
);

/// #3748: OEM MT7922 modules (Linux btusb quirks_table IDs) route to
/// MediaTek setup, and identity trusts the chip-id register when the
/// USB PID is not a known chip alias — while an unknown PID reporting
/// an unsupported chip is still refused before firmware access.
fn smoke_mtk_oem_pid_chip_register_identity() -> TestResult {
    use narf_bluetooth::btusb_quirks::{identify, Quirk};
    // 3563 ships as MT7921: do not pin all such modules to MT7922.
    let io = Replay::new(vec![
        (read_request(0x80000008), 0u32.to_le_bytes().to_vec()),
        (read_request(0x70010200), 0x7961u32.to_le_bytes().to_vec()),
        (read_request(0x80021004), 1u32.to_le_bytes().to_vec()),
        (read_request(0x70010020), 0x80u32.to_le_bytes().to_vec()),
    ]);
    if narf_scheduler::block_on_spin(read_identity(&io, 0x3563))
        != Ok(MtkFirmware::RamCode(
            "mediatek/BT_RAM_CODE_MT7961_1a_2_hdr.bin".into(),
        ))
    {
        return TestResult::Fail("OEM PID overrode the MT7961 register identity");
    }
    for (vendor, product) in [
        (0x13d3, 0x3585),
        (0x13d3, 0x3610),
        (0x0489, 0xe0d8),
        (0x0489, 0xe170),
    ] {
        if identify(vendor, product) != Some(Quirk::MediaTek) {
            return TestResult::Fail("OEM MT7922 ID bypassed MediaTek firmware setup");
        }
    }
    let reads = vec![
        (read_request(0x80000008), 0u32.to_le_bytes().to_vec()),
        (read_request(0x70010200), 0x7922u32.to_le_bytes().to_vec()),
        (read_request(0x80021004), 0u32.to_le_bytes().to_vec()),
        (read_request(0x70010020), 0u32.to_le_bytes().to_vec()),
    ];
    let io = Replay::new(reads);
    if narf_scheduler::block_on_spin(read_identity(&io, 0x3610))
        != Ok(MtkFirmware::RamCode(
            "mediatek/BT_RAM_CODE_MT7922_1_1_hdr.bin".into(),
        ))
    {
        return TestResult::Fail("OEM PID did not select MT7922 firmware by chip register");
    }
    let io = Replay::new(vec![
        (read_request(0x80000008), 0u32.to_le_bytes().to_vec()),
        (read_request(0x70010200), 0x7920u32.to_le_bytes().to_vec()),
    ]);
    if narf_scheduler::block_on_spin(read_identity(&io, 0x3610)) != Err(MtkError::UnsupportedDevice)
        || !io.writes.lock().is_empty()
    {
        return TestResult::Fail("unknown PID with unsupported chip was not refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb/mediatek",
    smoke_mtk_oem_pid_chip_register_identity
);

fn smoke_mtk_usb_patch_then_protocol_enable() -> TestResult {
    let io = Replay::new(vec![
        (WMT_REPLY, Vec::new()),
        response(1, 1),
        response(1, 0),
        response(1, 2),
        response(1, 2),
        response(1, 2),
        response(6, 0),
    ]);
    if narf_scheduler::block_on_spin(download_and_enable(&io, &image())).is_err() {
        return TestResult::Fail("native WMT conversation did not complete");
    }
    if !io.reads.lock().is_empty() || io.delays.lock().as_slice() != [500, 100_000] {
        return TestResult::Fail(
            "empty/progress WMT reply did not follow the USB polling protocol",
        );
    }
    let writes = io.writes.lock();
    if writes.len() != 7 {
        return TestResult::Fail("patch conversation lost a chunk or protocol enable");
    }
    for (i, flag, len) in [
        (0, 0, 53),
        (1, 0, 53),
        (2, 1, 250),
        (3, 2, 250),
        (4, 3, 100),
    ] {
        let (request, bytes) = &writes[i];
        if *request != HCI_COMMAND
            || bytes.len() != len + 8
            || bytes[..5] != [0x6f, 0xfc, (len + 5) as u8, 1, 1]
            || u16::from_le_bytes([bytes[5], bytes[6]]) != len as u16 + 1
            || bytes[7] != flag
        {
            return TestResult::Fail(
                "WMT command framing or section chunk flags diverged from USB protocol",
            );
        }
    }
    if writes[5]
        != (
            UsbRequest {
                rt: 0x5e,
                request: 2,
                value: 0x7401,
                index: 0x1890,
            },
            vec![1, 0, 1, 0],
        )
        || writes[6] != (HCI_COMMAND, vec![0x6f, 0xfc, 6, 1, 6, 2, 0, 0, 1])
    {
        return TestResult::Fail(
            "endpoint reset options and WMT function enable not ordered after patch download",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb/mediatek",
    smoke_mtk_usb_patch_then_protocol_enable
);

fn smoke_mtk_usb_loaded_patch_and_malformed_reply() -> TestResult {
    let io = Replay::new(vec![response(1, 2), response(6, 0)]);
    if narf_scheduler::block_on_spin(download_and_enable(&io, &image())).is_err()
        || io.writes.lock().len() != 3
    {
        return TestResult::Fail("raw DONE flag did not skip patch bytes and enable protocol");
    }
    for bytes in [
        vec![0xe4, 5, 2, 1, 5, 0, 0],
        vec![0xe4, 5, 2, 6, 1, 0, 0],
        vec![0xe4, 5, 1, 1, 1, 0, 0],
    ] {
        let io = Replay::new(vec![(WMT_REPLY, bytes)]);
        if narf_scheduler::block_on_spin(download_and_enable(&io, &image()))
            != Err(MtkError::WmtEvent)
            || io.writes.lock().len() != 1
        {
            return TestResult::Fail("malformed WMT reply allowed further firmware mutation");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb/mediatek",
    smoke_mtk_usb_loaded_patch_and_malformed_reply
);

fn smoke_mtk_usb_patch_progress_has_bounded_attempts() -> TestResult {
    let io = Replay::new((0..20).map(|_| response(1, 1)).collect());
    if narf_scheduler::block_on_spin(download_and_enable(&io, &image()))
        != Err(MtkError::PatchStatus(1))
        || io.writes.lock().len() != 20
        || io.delays.lock().len() != 19
    {
        return TestResult::Fail("WMT PROGRESS did not terminate without enabling Bluetooth");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb/mediatek",
    smoke_mtk_usb_patch_progress_has_bounded_attempts
);

/// #2406: a WMT reply poll whose status stage outlasts the xHCI
/// stage bound is retried until the WMT deadline, like an empty
/// reply, instead of failing setup on the first slow stage.
fn smoke_mtk_usb_wmt_reply_poll_retries_stage_timeout() -> TestResult {
    let io = Replay::new(vec![response(1, 2), response(6, 0)]);
    *io.read_failures.lock() = 2;
    if narf_scheduler::block_on_spin(download_and_enable(&io, &image())).is_err()
        || !io.reads.lock().is_empty()
        || io.delays.lock().as_slice() != [500, 500]
        || io.writes.lock().len() != 3
    {
        return TestResult::Fail("slow WMT reply stage failed setup instead of re-polling");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb/mediatek",
    smoke_mtk_usb_wmt_reply_poll_retries_stage_timeout
);

/// FUNC_CTRL query reply carrying a BE16 function status.
fn func_status(status: u16) -> (UsbRequest, Vec<u8>) {
    let [hi, lo] = status.to_be_bytes();
    (WMT_REPLY, vec![0xe4, 7, 2, 6, 3, 0, 0, hi, lo])
}

/// MT7663 answers in register 0x80000008 and MT7668 in the chip-id
/// register; both take Linux's legacy patch files, and neither reads
/// the RAM-code version registers.
fn smoke_mtk_legacy_chip_identity() -> TestResult {
    use narf_bluetooth::btusb_quirks::{identify, Quirk};
    for (vendor, product) in [
        (0x13d3, 0x3560),
        (0x043e, 0x310c),
        (0x04ca, 0x3801),
        (0x043e, 0x3109),
    ] {
        if identify(vendor, product) != Some(Quirk::MediaTek) {
            return TestResult::Fail("MT7615E / MT7663 / MT7668 ID bypassed MediaTek setup");
        }
    }
    let io = Replay::new(vec![(
        read_request(0x80000008),
        0x7663u32.to_le_bytes().to_vec(),
    )]);
    if narf_scheduler::block_on_spin(read_identity(&io, 0x310c))
        != Ok(MtkFirmware::Legacy("mediatek/mt7663pr2h.bin"))
        || !io.reads.lock().is_empty()
    {
        return TestResult::Fail("MT7663 not identified from register 0x80000008");
    }
    let io = Replay::new(vec![
        (read_request(0x80000008), 0u32.to_le_bytes().to_vec()),
        (read_request(0x70010200), 0x7668u32.to_le_bytes().to_vec()),
    ]);
    if narf_scheduler::block_on_spin(read_identity(&io, 0x3109))
        != Ok(MtkFirmware::Legacy("mediatek/mt7668pr2h.bin"))
        || !io.reads.lock().is_empty()
    {
        return TestResult::Fail("MT7668 not identified from the chip-id register");
    }
    // A PID pinned to MT7922 still refuses an MT7663.
    let io = Replay::new(vec![(
        read_request(0x80000008),
        0x7663u32.to_le_bytes().to_vec(),
    )]);
    if narf_scheduler::block_on_spin(read_identity(&io, 0x0616)) != Err(MtkError::UnsupportedDevice)
    {
        return TestResult::Fail("MT7922 alias accepted an MT7663");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb/mediatek", smoke_mtk_legacy_chip_identity);

/// Legacy patch download (Linux `btmtk_setup_firmware`): data RAM on,
/// the file past its 30-byte header in 250-byte chunks flagged 1 / 2 /
/// 3, WMT RST flag 4, then the function query and enable.
fn smoke_mtk_legacy_patch_then_function_enable() -> TestResult {
    let single = legacy_chunks(&[0u8; 10]);
    if single.len() != 1 || single[0].0 != 3 {
        return TestResult::Fail("single-chunk legacy patch not flagged last");
    }

    // 30-byte header + 600-byte body: chunks of 250, 250, 100.
    let mut file = vec![0x11u8; 30];
    file.extend(core::iter::repeat_n(0xaa, 600));
    let io = Replay::new(vec![
        response(0x17, 2), // SEMAPHORE: no patch yet
        response(6, 0),    // FUNC_CTRL: data RAM on
        response(1, 1),
        response(1, 1),
        response(1, 2),
        response(7, 0),     // RST
        func_status(0x420), // still starting
        func_status(0x000), // off
        response(6, 0),     // enable
    ]);
    if narf_scheduler::block_on_spin(legacy_setup(&io, Some(&file))).is_err()
        || !io.reads.lock().is_empty()
    {
        return TestResult::Fail("legacy WMT conversation did not complete");
    }
    let writes = io.writes.lock();
    let wmt = |i: usize| -> (u8, u8, usize) {
        let bytes = &writes[i].1;
        (bytes[4], bytes[7], bytes.len() - 8)
    };
    let want: [(u8, u8, usize); 9] = [
        (0x17, 1, 0),
        (6, 3, 1),
        (1, 1, 250),
        (1, 2, 250),
        (1, 3, 100),
        (7, 4, 0),
        (6, 4, 1),
        (6, 4, 1),
        (6, 0, 1),
    ];
    if writes.len() != want.len() || (0..want.len()).any(|i| wmt(i) != want[i]) {
        return TestResult::Fail("legacy WMT commands or chunk flags diverged from Linux");
    }
    if writes[2].1[8..].iter().any(|b| *b != 0xaa) {
        return TestResult::Fail("legacy patch header was sent");
    }
    if io.delays.lock().as_slice() != [12_000, 2_000] {
        return TestResult::Fail("legacy activation / function poll delays wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb/mediatek",
    smoke_mtk_legacy_patch_then_function_enable
);

/// A legacy ROM that already holds its patch and has the function on
/// needs neither the patch file nor an enable.
fn smoke_mtk_legacy_already_patched_and_on() -> TestResult {
    let io = Replay::new(vec![response(0x17, 1), func_status(0x404)]);
    if narf_scheduler::block_on_spin(legacy_setup(&io, None)).is_err()
        || io.writes.lock().len() != 2
    {
        return TestResult::Fail("patched, enabled legacy part was patched or enabled again");
    }
    // An unpatched ROM without its patch file fails before writing.
    let io = Replay::new(vec![response(0x17, 2)]);
    if narf_scheduler::block_on_spin(legacy_setup(&io, None)) != Err(MtkError::FirmwareUnavailable)
        || io.writes.lock().len() != 1
    {
        return TestResult::Fail("missing legacy patch did not stop setup");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/usb/btusb/mediatek",
    smoke_mtk_legacy_already_patched_and_on
);

/// Legacy patch edge cases: a body that is an exact multiple of the
/// chunk size ends on a full last chunk, a header-only file goes
/// straight to the reset, and a file shorter than its header is
/// refused before any data RAM is powered on.
fn smoke_mtk_legacy_patch_edges() -> TestResult {
    let body = [0u8; 500];
    let flags: Vec<(u8, usize)> = legacy_chunks(&body)
        .iter()
        .map(|(flag, chunk)| (*flag, chunk.len()))
        .collect();
    if flags != [(1, 250), (3, 250)] {
        return TestResult::Fail("500-byte legacy body chunked wrong");
    }

    let header_only = [0u8; 30];
    let io = Replay::new(vec![
        response(0x17, 2),
        response(6, 0),
        response(7, 0),
        func_status(0x404),
    ]);
    if narf_scheduler::block_on_spin(legacy_setup(&io, Some(&header_only))).is_err()
        || io.writes.lock().len() != 4
        || io.writes.lock()[2].1[4] != 7
    {
        return TestResult::Fail("header-only legacy patch did not go straight to the reset");
    }

    let io = Replay::new(vec![response(0x17, 2)]);
    if narf_scheduler::block_on_spin(legacy_setup(&io, Some(&[0u8; 29])))
        != Err(MtkError::FirmwareInvalid)
        || io.writes.lock().len() != 1
    {
        return TestResult::Fail("legacy patch shorter than its header accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/btusb/mediatek", smoke_mtk_legacy_patch_edges);
