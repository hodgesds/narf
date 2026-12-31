// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: property tag encode/decode against the Linux
//! tag layouts, the mailbox protocol state machine against a
//! register model, and DT discovery against a Pi 4 shaped tree
//! (Linux `bcm283x.dtsi` / `bcm2711.dtsi` node values).

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// A mailbox register model: status bits derive from a scripted
/// transmit-full countdown and a reply queue. Writing
/// `MAIL1_WRT` optionally enqueues the echo reply a firmware
/// would send, optionally preceded by scripted strays.
#[derive(Debug)]
struct Model {
    inner: IrqSafeSpinLock<ModelInner>,
}

#[derive(Debug, Default)]
struct ModelInner {
    /// `MAIL1_STA` reads reporting FULL before clearing.
    tx_full_reads: u32,
    /// Replies waiting in mailbox 0.
    replies: VecDeque<u32>,
    /// Strays to enqueue ahead of the echo reply.
    strays: Vec<u32>,
    /// Whether a write enqueues its echo reply.
    auto_reply: bool,
    /// Every `(offset, value)` write, in order.
    writes: Vec<(usize, u32)>,
    /// Last config-register write.
    config: u32,
}

impl Model {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: IrqSafeSpinLock::new(ModelInner::default()),
        })
    }
}

struct Shared(Arc<Model>);

impl MboxIo for Shared {
    fn read32(&self, off: usize) -> u32 {
        let mut inner = self.0.inner.lock();
        match off {
            MAIL1_STA => {
                if inner.tx_full_reads > 0 {
                    inner.tx_full_reads -= 1;
                    STATUS_FULL
                } else {
                    0
                }
            }
            MAIL0_STA => {
                if inner.replies.is_empty() {
                    STATUS_EMPTY
                } else {
                    0
                }
            }
            MAIL0_RD => inner.replies.pop_front().unwrap_or(0),
            MAIL0_CNF => inner.config,
            _ => 0,
        }
    }

    fn write32(&self, off: usize, val: u32) {
        let mut inner = self.0.inner.lock();
        inner.writes.push((off, val));
        match off {
            MAIL1_WRT => {
                if inner.auto_reply {
                    let strays = core::mem::take(&mut inner.strays);
                    inner.replies.extend(strays);
                    inner.replies.push_back(val);
                }
            }
            MAIL0_CNF => inner.config = val,
            _ => {}
        }
    }
}

fn smoke_mbox_tag_encode() -> TestResult {
    // Clock rate query + framebuffer mode/allocate in one buffer,
    // the bare-metal bring-up shape. Words pinned exactly: header,
    // tag headers (value size = max(request, response)), values,
    // end tag.
    let mut words = [0u32; 40];
    let used = {
        let mut buf = match PropertyBuffer::new(&mut words) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("buffer rejected"),
        };
        if buf.get_clock_rate(ClockId::Uart).is_err()
            || buf.framebuffer_set_physical(1920, 1080).is_err()
            || buf.framebuffer_set_virtual(1920, 1080).is_err()
            || buf.framebuffer_set_depth(32).is_err()
            || buf.framebuffer_allocate(4096).is_err()
            || buf.framebuffer_get_pitch().is_err()
        {
            return TestResult::Fail("tag push failed");
        }
        buf.finish()
    };
    let expect: [u32; 31] = [
        31 * 4,
        STATUS_REQUEST,
        tag::GET_CLOCK_RATE,
        8,
        4,
        2, // UART clock id; the rate itself is never hardcoded
        0,
        tag::FRAMEBUFFER_SET_PHYSICAL_WIDTH_HEIGHT,
        8,
        8,
        1920,
        1080,
        tag::FRAMEBUFFER_SET_VIRTUAL_WIDTH_HEIGHT,
        8,
        8,
        1920,
        1080,
        tag::FRAMEBUFFER_SET_DEPTH,
        4,
        4,
        32,
        tag::FRAMEBUFFER_ALLOCATE,
        8,
        4,
        4096,
        0,
        tag::FRAMEBUFFER_GET_PITCH,
        4,
        0,
        0,
        TAG_END,
    ];
    if used != 31 || words[..31] != expect {
        return TestResult::Fail("encoded buffer mismatch");
    }
    // Set-clock-rate carries the skip-turbo word.
    let mut words = [0u32; 12];
    let used = {
        let mut buf = PropertyBuffer::new(&mut words).unwrap();
        if buf
            .set_clock_rate(ClockId::Emmc2, 200_000_000, true)
            .is_err()
        {
            return TestResult::Fail("set clock rate push failed");
        }
        buf.finish()
    };
    if used != 9
        || words[2] != tag::SET_CLOCK_RATE
        || words[3] != 12
        || words[4] != 12
        || words[5..8] != [12, 200_000_000, 1]
        || words[8] != TAG_END
    {
        return TestResult::Fail("set clock rate encoding mismatch");
    }
    // A buffer too small for the tag plus end tag is refused,
    // not truncated.
    let mut tiny = [0u32; 6];
    let mut buf = PropertyBuffer::new(&mut tiny).unwrap();
    if buf.get_clock_rate(ClockId::Core) != Err(Error::BufferTooSmall) {
        return TestResult::Fail("oversized tag accepted");
    }
    // Clock ids round-trip; unmodelled ids do not decode.
    if ClockId::from_raw(1) != Some(ClockId::Emmc)
        || ClockId::from_raw(12) != Some(ClockId::Emmc2)
        || ClockId::from_raw(0).is_some()
        || ClockId::from_raw(15).is_some()
    {
        return TestResult::Fail("clock id decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_mbox", smoke_mbox_tag_encode);

/// Simulate the firmware answering `words` in place: success
/// code, per-tag response bit + length, and the value words the
/// caller patches in before calling.
fn firmware_answer(words: &mut [u32]) {
    words[1] = STATUS_SUCCESS;
    let mut at = 2;
    while words[at] != TAG_END {
        let buf_size = words[at + 1];
        words[at + 2] = TAG_RESPONSE_BIT | buf_size;
        at += 3 + (buf_size / 4) as usize;
    }
}

fn smoke_mbox_tag_decode() -> TestResult {
    let mut words = [0u32; 40];
    let used = {
        let mut buf = PropertyBuffer::new(&mut words).unwrap();
        let _ = buf.get_clock_rate(ClockId::Uart);
        let _ = buf.framebuffer_allocate(4096);
        let _ = buf.framebuffer_get_pitch();
        buf.finish()
    };
    // Unprocessed buffer: still the request code.
    if decode_clock_rate(&words[..used], tag::GET_CLOCK_RATE, ClockId::Uart)
        != Err(Error::NotProcessed)
    {
        return TestResult::Fail("request buffer decoded as response");
    }
    // Firmware values: UART rate as reported (fixture value, not
    // a claim about hardware), framebuffer base/size, pitch.
    words[6] = 48_000_000;
    words[10] = 0x3c00_0000;
    words[11] = 1920 * 1080 * 4;
    words[15] = 1920 * 4;
    firmware_answer(&mut words[..used]);
    if decode_clock_rate(&words[..used], tag::GET_CLOCK_RATE, ClockId::Uart) != Ok(48_000_000) {
        return TestResult::Fail("clock rate decode mismatch");
    }
    if decode_clock_rate(&words[..used], tag::GET_CLOCK_RATE, ClockId::Core)
        != Err(Error::ClockMismatch { want: 4, got: 2 })
    {
        return TestResult::Fail("clock mismatch not refused");
    }
    match decode_framebuffer_allocate(&words[..used]) {
        Ok(fb) if fb.bus_addr == 0x3c00_0000 && fb.size == 1920 * 1080 * 4 => {}
        _ => return TestResult::Fail("framebuffer allocate decode mismatch"),
    }
    if decode_word(&words[..used], tag::FRAMEBUFFER_GET_PITCH) != Ok(1920 * 4) {
        return TestResult::Fail("pitch decode mismatch");
    }
    if decode_dimensions(&words[..used], tag::FRAMEBUFFER_GET_PHYSICAL_WIDTH_HEIGHT)
        != Err(Error::TagAbsent(tag::FRAMEBUFFER_GET_PHYSICAL_WIDTH_HEIGHT))
    {
        return TestResult::Fail("absent tag not reported");
    }
    // Firmware error code.
    words[1] = STATUS_ERROR;
    if decode_word(&words[..used], tag::FRAMEBUFFER_GET_PITCH) != Err(Error::FirmwareError) {
        return TestResult::Fail("firmware error not reported");
    }
    words[1] = STATUS_SUCCESS;
    // A tag without the response bit is malformed, not a value.
    words[4] = 4;
    if decode_clock_rate(&words[..used], tag::GET_CLOCK_RATE, ClockId::Uart)
        != Err(Error::MalformedTag(tag::GET_CLOCK_RATE))
    {
        return TestResult::Fail("tag without response bit accepted");
    }
    // Zero framebuffer base is a refusal, not an allocation.
    words[4] = TAG_RESPONSE_BIT | 8;
    words[10] = 0;
    if decode_framebuffer_allocate(&words[..used]) != Err(Error::FramebufferNotAllocated) {
        return TestResult::Fail("zero framebuffer accepted");
    }
    // Header size past the slice is malformed.
    words[0] = 0x1000;
    if parse_response(&words[..used]).is_ok() {
        return TestResult::Fail("oversized buffer accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_mbox", smoke_mbox_tag_decode);

fn smoke_mbox_vl805_notify_tag() -> TestResult {
    // The single-tag property Linux submits for the Pi 4's
    // VL805 at 01:00.0 (`dev_addr = 1 << 20`): header, tag,
    // value size, request length, dev_addr, end tag.
    if tag::NOTIFY_XHCI_RESET != 0x0003_0058 {
        return TestResult::Fail("NOTIFY_XHCI_RESET tag id mismatch");
    }
    let mut words = [0u32; 8];
    let used = {
        let mut buf = match PropertyBuffer::new(&mut words) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("buffer rejected"),
        };
        if buf.notify_xhci_reset(1 << 20).is_err() {
            return TestResult::Fail("notify tag push failed");
        }
        buf.finish()
    };
    let expect: [u32; 7] = [
        7 * 4,
        STATUS_REQUEST,
        tag::NOTIFY_XHCI_RESET,
        4,
        4,
        1 << 20,
        TAG_END,
    ];
    if words[..used] != expect {
        return TestResult::Fail("notify tag encode mismatch");
    }
    // Success is the buffer code alone (no response value):
    // the answered buffer parses, the errored one does not.
    firmware_answer(&mut words[..used]);
    match parse_response(&words[..used]) {
        Ok(mut tags) => match tags.next() {
            Some(Ok(view))
                if view.tag == tag::NOTIFY_XHCI_RESET
                    && view.value.len() == 1
                    && view.value[0] == 1 << 20 => {}
            _ => return TestResult::Fail("notify response tag mismatch"),
        },
        Err(_) => return TestResult::Fail("notify success response rejected"),
    }
    words[1] = STATUS_ERROR;
    if !matches!(parse_response(&words[..used]), Err(Error::FirmwareError)) {
        return TestResult::Fail("notify firmware error not reported");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_mbox", smoke_mbox_vl805_notify_tag);

fn smoke_mbox_state_machine() -> TestResult {
    let model = Model::new();
    let mut mbox = Mailbox::new(Shared(model.clone()));
    // Misaligned bus address never reaches the hardware.
    if mbox.try_send(0x1000_0004) != Err(Error::MisalignedBusAddress(0x1000_0004))
        || mbox.state() != State::Idle
        || !model.inner.lock().writes.is_empty()
    {
        return TestResult::Fail("misaligned send not refused cleanly");
    }
    // Full FIFO: send reports not-sent and stays idle, then
    // succeeds once the FIFO drains.
    model.inner.lock().tx_full_reads = 2;
    model.inner.lock().auto_reply = true;
    // Strays ahead of the real reply: wrong channel, then wrong
    // payload on the right channel.
    model.inner.lock().strays = alloc::vec![
        encode_message(9, 0x1000_0000).unwrap(),
        encode_message(CHANNEL_PROPERTY, 0x2000_0000).unwrap(),
    ];
    if mbox.transact(0x1000_0000, 8) != Ok(0x1000_0000) {
        return TestResult::Fail("transact did not complete");
    }
    if mbox.state() != State::Idle || mbox.strays() != 2 {
        return TestResult::Fail("strays not discarded/counted");
    }
    let writes = model.inner.lock().writes.clone();
    if writes != alloc::vec![(MAIL1_WRT, 0x1000_0000 | CHANNEL_PROPERTY)] {
        return TestResult::Fail("mailbox write mismatch");
    }
    // Timeout leaves the transaction outstanding; a second send
    // is Busy until drain consumes the late reply.
    model.inner.lock().auto_reply = false;
    if mbox.transact(0x1000_0000, 4) != Err(Error::Timeout)
        || mbox.state()
            != (State::Awaiting {
                bus_addr: 0x1000_0000,
            })
    {
        return TestResult::Fail("timeout did not leave transaction outstanding");
    }
    if mbox.try_send(0x1000_0000) != Err(Error::Busy) {
        return TestResult::Fail("second send while awaiting not busy");
    }
    if mbox.drain(2) != Err(Error::Timeout) {
        return TestResult::Fail("drain without reply succeeded");
    }
    model
        .inner
        .lock()
        .replies
        .push_back(encode_message(CHANNEL_PROPERTY, 0x1000_0000).unwrap());
    if mbox.drain(2).is_err() || mbox.state() != State::Idle {
        return TestResult::Fail("drain did not consume late reply");
    }
    // Permanently full FIFO: TxFull, still idle.
    model.inner.lock().tx_full_reads = 100;
    if mbox.transact(0x1000_0000, 4) != Err(Error::TxFull) || mbox.state() != State::Idle {
        return TestResult::Fail("full FIFO not reported as TxFull");
    }
    // IRQ config bit, Linux startup/shutdown values.
    mbox.set_irq_enable(true);
    if model.inner.lock().config != CONFIG_IRQ_ENABLE {
        return TestResult::Fail("irq enable write mismatch");
    }
    mbox.set_irq_enable(false);
    if model.inner.lock().config != 0 {
        return TestResult::Fail("irq disable write mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_mbox", smoke_mbox_state_machine);

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` 1/1 cells with the `bcm2711.dtsi` ranges
/// windows; `mailbox@7e00b880` (`reg = <0x7e00b880 0x40>`,
/// GIC `interrupts = <0 33 4>`, `#mbox-cells = <0>`) and the
/// `raspberrypi,bcm2835-firmware` node linking back via `mboxes`.
fn pi4_tree(mailbox_status: &'static [u8], mbox_cells: u32) -> Vec<u8> {
    pi4_tree_fw(
        mailbox_status,
        mbox_cells,
        b"raspberrypi,bcm2835-firmware\0",
    )
}

fn pi4_tree_fw(
    mailbox_status: &'static [u8],
    mbox_cells: u32,
    fw_compat: &'static [u8],
) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[
        0x7e00_0000,
        0,
        0xfe00_0000,
        0x0180_0000, //
        0x7c00_0000,
        0,
        0xfc00_0000,
        0x0200_0000, //
        0x4000_0000,
        0,
        0xff80_0000,
        0x0080_0000,
    ]);
    // BCM2711 `/soc` dma-ranges: child 1 cell, parent 2
    // cells, size 1 cell — RAM 0..1 GiB at bus +0xc000_0000.
    let dma_ranges = be(&[0xc000_0000, 0, 0, 0x4000_0000]);
    let clocks_phandle = be(&[0x32]);
    let phandle = be(&[0x31]);
    let reg = be(&[0x7e00_b880, 0x40]);
    let irq = be(&[0, 33, 4]);
    let cells = be(&[mbox_cells]);
    let soc_children = [
        TreeNode {
            name: "mailbox@7e00b880",
            props: &[
                ("compatible", b"brcm,bcm2835-mbox\0"),
                ("reg", &reg[..]),
                ("interrupts", &irq[..]),
                ("#mbox-cells", &cells[..]),
                ("phandle", &phandle[..]),
                ("status", mailbox_status),
            ],
            children: &[],
        },
        TreeNode {
            name: "firmware",
            props: &[
                ("compatible", fw_compat),
                ("mboxes", &phandle[..]),
                ("#power-domain-cells", &one[..]),
            ],
            children: &[TreeNode {
                name: "clocks",
                props: &[
                    ("compatible", b"raspberrypi,firmware-clocks\0"),
                    ("#clock-cells", &one[..]),
                    ("phandle", &clocks_phandle[..]),
                ],
                children: &[],
            }],
        },
    ];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "soc",
            props: &[
                ("#address-cells", &one[..]),
                ("#size-cells", &one[..]),
                ("ranges", &soc_ranges[..]),
                ("dma-ranges", &dma_ranges[..]),
            ],
            children: &soc_children,
        }],
    )
}

fn smoke_mbox_dt_parse_pi4() -> TestResult {
    let blob = pi4_tree(b"okay\0", 0);
    let node = match find_dt(&blob) {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("pi4 mailbox node did not parse"),
    };
    if node.path != "/soc/mailbox@7e00b880"
        || node.reg != 0xfe00_b880
        || node.reg_size != 0x40
        || node.interrupts != [0, 33, 4]
        || node.interrupt_cells != 3
        || !node.firmware_linked
        || node.firmware_clocks_phandle != Some(0x32)
        || node.dma_ranges
            != [DmaRange {
                bus: 0xc000_0000,
                cpu: 0,
                size: 0x4000_0000,
            }]
    {
        return TestResult::Fail("pi4 mailbox parse mismatch");
    }
    if find_dt(&pi4_tree(b"disabled\0", 0)) != Err(DtError::NotFound) {
        return TestResult::Fail("disabled mailbox node parsed");
    }
    if find_dt(&pi4_tree(b"okay\0", 1)) != Err(DtError::BadMboxCells) {
        return TestResult::Fail("nonzero #mbox-cells accepted");
    }
    // The legacy firmware compatible spelling links too; an
    // unrelated compatible does not.
    let legacy = pi4_tree_fw(b"okay\0", 0, b"raspberrypi,firmware\0");
    if !find_dt(&legacy).is_ok_and(|n| n.firmware_linked) {
        return TestResult::Fail("legacy firmware compatible did not link");
    }
    let unrelated = pi4_tree_fw(b"okay\0", 0, b"raspberrypi,other\0");
    if !find_dt(&unrelated).is_ok_and(|n| !n.firmware_linked) {
        return TestResult::Fail("unrelated compatible linked as firmware");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_mbox", smoke_mbox_dt_parse_pi4);

/// A scripted firmware clock transport: rates by clock id, set
/// records the request and answers the rate it was given. The
/// UART rate here is a fixture answer from the scripted
/// firmware, not a claim about Pi 4 silicon — the provider must
/// report whatever the firmware says.
struct ScriptedFirmware {
    rates: IrqSafeSpinLock<Vec<(ClockId, u32)>>,
}

impl FirmwareClockTransport for ScriptedFirmware {
    fn get_clock_rate(&self, clock: ClockId) -> Result<u32, Error> {
        self.rates
            .lock()
            .iter()
            .find(|(id, _)| *id == clock)
            .map(|(_, rate)| *rate)
            .ok_or(Error::FirmwareError)
    }

    fn set_clock_rate(&self, clock: ClockId, rate_hz: u32) -> Result<u32, Error> {
        let mut rates = self.rates.lock();
        if let Some(slot) = rates.iter_mut().find(|(id, _)| *id == clock) {
            slot.1 = rate_hz;
        } else {
            rates.push((clock, rate_hz));
        }
        Ok(rate_hz)
    }

    fn clock_rate_range(&self, clock: ClockId) -> Result<(u32, u32), Error> {
        match clock {
            ClockId::Arm => Ok((600_000_000, 1_500_000_000)),
            _ => Err(Error::FirmwareError),
        }
    }
}

fn smoke_mbox_firmware_clock_provider() -> TestResult {
    let provider = FirmwareClockProvider::new(ScriptedFirmware {
        rates: IrqSafeSpinLock::new(alloc::vec![(ClockId::Uart, 54_000_000)]),
    });
    let uart = narf_clk::Clock::from_provider(Arc::new(provider), alloc::vec![ClockId::Uart.raw()]);
    // The provider reports the firmware's answer verbatim; it
    // neither knows nor hardcodes a Pi UARTCLK.
    if uart.rate() != Ok(54_000_000) {
        return TestResult::Fail("firmware clock rate must be the firmware answer");
    }
    if uart.prepare_enable().is_err() || !uart.is_enabled() {
        return TestResult::Fail("firmware clock must prepare/enable");
    }
    uart.disable_unprepare();
    if uart.set_rate(48_000_000) != Ok(48_000_000) || uart.rate() != Ok(48_000_000) {
        return TestResult::Fail("firmware clock set_rate must reach the transport");
    }
    // The firmware moves the clock of the CPUs anywhere in its
    // range. Nothing is known of the others.
    let arm = narf_clk::Clock::from_provider(
        Arc::new(FirmwareClockProvider::new(ScriptedFirmware {
            rates: IrqSafeSpinLock::new(alloc::vec![(ClockId::Arm, 1_000_000_000)]),
        })),
        alloc::vec![ClockId::Arm.raw()],
    );
    if arm.round_rate(0) != Ok(600_000_000)
        || arm.round_rate(700_000_001) != Ok(700_000_001)
        || arm.round_rate(u64::MAX) != Ok(1_500_000_000)
        || uart.round_rate(1) != Ok(48_000_000)
    {
        return TestResult::Fail("firmware clock rounds outside its range");
    }
    // A specifier that is not a modelled clock id is refused,
    // not sent to the firmware.
    let bogus = narf_clk::Clock::from_provider(
        Arc::new(FirmwareClockProvider::new(ScriptedFirmware {
            rates: IrqSafeSpinLock::new(Vec::new()),
        })),
        alloc::vec![0],
    );
    if bogus.rate() != Err(narf_clk::ClockError::InvalidSpecifier) {
        return TestResult::Fail("unmodelled clock id must be refused");
    }
    // A modelled id the firmware does not answer for is a
    // hardware failure, not an invented rate.
    let unanswered = narf_clk::Clock::from_provider(
        Arc::new(FirmwareClockProvider::new(ScriptedFirmware {
            rates: IrqSafeSpinLock::new(Vec::new()),
        })),
        alloc::vec![ClockId::Core.raw()],
    );
    if unanswered.rate() != Err(narf_clk::ClockError::Hardware) {
        return TestResult::Fail("unanswered firmware clock must be Hardware");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/bcm2835_mbox",
    smoke_mbox_firmware_clock_provider
);

fn smoke_mbox_dma_ranges() -> TestResult {
    // Pi 4 shape (1/2/1 cells) and BCM283x shape (1/1/1).
    let pi4 = parse_dma_ranges(&be(&[0xc000_0000, 0, 0, 0x4000_0000]), 1, 2, 1);
    if pi4.len() != 1 || dma_to_bus(&pi4, 0x1000_0000) != Some(0xd000_0000) {
        return TestResult::Fail("pi4 dma-ranges translation mismatch");
    }
    if dma_to_bus(&pi4, 0x4000_0000).is_some() {
        return TestResult::Fail("address past dma-ranges window translated");
    }
    if pi4[0].to_cpu(0xd000_0000) != Some(0x1000_0000) {
        return TestResult::Fail("dma-ranges inverse translation mismatch");
    }
    let bcm283x = parse_dma_ranges(&be(&[0xc000_0000, 0, 0x3f00_0000]), 1, 1, 1);
    if bcm283x.len() != 1 || dma_to_bus(&bcm283x, 0x1000) != Some(0xc000_1000) {
        return TestResult::Fail("bcm283x dma-ranges translation mismatch");
    }
    // Malformed properties yield no ranges, never a partial
    // translation: partial entry, zero size, empty.
    if !parse_dma_ranges(&be(&[0xc000_0000, 0]), 1, 2, 1).is_empty()
        || !parse_dma_ranges(&be(&[0xc000_0000, 0, 0, 0]), 1, 2, 1).is_empty()
        || !parse_dma_ranges(&[], 1, 2, 1).is_empty()
    {
        return TestResult::Fail("malformed dma-ranges accepted");
    }
    // No ranges, no live transport: the alias is not invented.
    if LiveFirmwareTransport::new(Vec::new()).is_some() {
        return TestResult::Fail("live transport built without dma-ranges");
    }
    if LiveFirmwareTransport::new(pi4).is_none() {
        return TestResult::Fail("live transport refused with dma-ranges");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_mbox", smoke_mbox_dma_ranges);

fn smoke_mbox_framebuffer_alloc() -> TestResult {
    // Build the allocation request and check the tag order is
    // Linux bcm2708_fb_set_par's, then play firmware: success
    // code, response bit + length per tag, allocate/pitch/depth
    // answers in place.
    let ranges = parse_dma_ranges(&be(&[0xc000_0000, 0, 0, 0x4000_0000]), 1, 2, 1);
    let reply = |depth: u32, pitch: u32, base: u32| -> Vec<u32> {
        let mut words = alloc::vec![0u32; 64];
        let used = build_framebuffer_request(&mut words, 1920, 1080).unwrap();
        words.truncate(used);
        words[1] = STATUS_SUCCESS;
        let mut at = 2;
        while words[at] != TAG_END {
            let buf = words[at + 1];
            words[at + 2] = TAG_RESPONSE_BIT | buf;
            match words[at] {
                tag::FRAMEBUFFER_ALLOCATE => {
                    words[at + 3] = base;
                    words[at + 4] = pitch * 1080;
                }
                tag::FRAMEBUFFER_GET_PITCH => words[at + 3] = pitch,
                tag::FRAMEBUFFER_GET_DEPTH => words[at + 3] = depth,
                _ => {}
            }
            at += 3 + (buf / 4) as usize;
        }
        words
    };
    let mut words = alloc::vec![0u32; 64];
    if build_framebuffer_request(&mut words, 0, 1080) != Err(Error::FramebufferNoMode) {
        return TestResult::Fail("zero-width framebuffer request built");
    }
    let used = match build_framebuffer_request(&mut words, 1920, 1080) {
        Ok(used) => used,
        Err(_) => return TestResult::Fail("framebuffer request did not build"),
    };
    let mut order = Vec::new();
    let mut at = 2;
    while words[at] != TAG_END {
        order.push(words[at]);
        at += 3 + (words[at + 1] / 4) as usize;
    }
    if at + 1 != used
        || order
            != alloc::vec![
                tag::FRAMEBUFFER_SET_PHYSICAL_WIDTH_HEIGHT,
                tag::FRAMEBUFFER_SET_VIRTUAL_WIDTH_HEIGHT,
                tag::FRAMEBUFFER_SET_DEPTH,
                tag::FRAMEBUFFER_SET_VIRTUAL_OFFSET,
                tag::FRAMEBUFFER_ALLOCATE,
                tag::FRAMEBUFFER_GET_PITCH,
                tag::FRAMEBUFFER_GET_DEPTH,
            ]
    {
        return TestResult::Fail("framebuffer tag order mismatch");
    }
    // Happy path: bus 0xde00_0000 is phys 0x1e00_0000 through
    // the Pi 4 alias window.
    match decode_framebuffer(&reply(32, 1920 * 4, 0xde00_0000), &ranges) {
        Ok(fb)
            if fb.phys == 0x1e00_0000
                && (fb.width, fb.height, fb.pitch, fb.bpp) == (1920, 1080, 7680, 32) => {}
        _ => return TestResult::Fail("framebuffer decode mismatch"),
    }
    // Refusals: wrong depth, pitch that cannot hold a row,
    // base outside the alias window.
    if decode_framebuffer(&reply(16, 1920 * 4, 0xde00_0000), &ranges)
        != Err(Error::FramebufferUnsupportedDepth(16))
    {
        return TestResult::Fail("16bpp framebuffer accepted");
    }
    if decode_framebuffer(&reply(32, 1024, 0xde00_0000), &ranges)
        != Err(Error::FramebufferBadGeometry)
    {
        return TestResult::Fail("short-pitch framebuffer accepted");
    }
    if decode_framebuffer(&reply(32, 1920 * 4, 0x1000_0000), &ranges)
        != Err(Error::FramebufferBadGeometry)
    {
        return TestResult::Fail("out-of-window framebuffer base accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/bcm2835_mbox",
    smoke_mbox_framebuffer_alloc
);

fn smoke_mbox_firmware_power_thermal_voltage() -> TestResult {
    // Tag ids pinned to raspberrypi-firmware.h.
    if tag::GET_POWER_STATE != 0x0002_0001
        || tag::SET_POWER_STATE != 0x0002_8001
        || tag::GET_CLOCK_STATE != 0x0003_0001
        || tag::GET_VOLTAGE != 0x0003_0003
        || tag::GET_MAX_CLOCK_RATE != 0x0003_0004
        || tag::GET_MAX_VOLTAGE != 0x0003_0005
        || tag::GET_TEMPERATURE != 0x0003_0006
        || tag::GET_MIN_CLOCK_RATE != 0x0003_0007
        || tag::GET_MIN_VOLTAGE != 0x0003_0008
        || tag::GET_MAX_TEMPERATURE != 0x0003_000a
        || tag::GET_DOMAIN_STATE != 0x0003_0030
        || tag::GET_THROTTLED != 0x0003_0046
        || tag::SET_CLOCK_STATE != 0x0003_8001
        || tag::SET_DOMAIN_STATE != 0x0003_8030
    {
        return TestResult::Fail("firmware tag id mismatch");
    }
    // Voltage id order: SDRAM_P (3) before SDRAM_I (4).
    if VoltageId::Core.raw() != 1
        || VoltageId::SdramC.raw() != 2
        || VoltageId::SdramP.raw() != 3
        || VoltageId::SdramI.raw() != 4
        || VoltageId::from_raw(0).is_some()
        || VoltageId::from_raw(5).is_some()
    {
        return TestResult::Fail("voltage id mismatch");
    }
    // Power domains: DT index is firmware index minus one;
    // the old interface has its own USB/V3D indices.
    if POWER_DOMAIN_COUNT != 23
        || PowerDomain::Usb.dt_index() != 6
        || PowerDomain::Usb.firmware_index() != 7
        || PowerDomain::Usb.old_firmware_index() != Some(3)
        || PowerDomain::V3d.dt_index() != 10
        || PowerDomain::V3d.firmware_index() != 11
        || PowerDomain::V3d.old_firmware_index() != Some(10)
        || PowerDomain::Hdmi.old_firmware_index().is_some()
        || PowerDomain::from_dt_index(22) != Some(PowerDomain::Arm)
        || PowerDomain::from_dt_index(23).is_some()
    {
        return TestResult::Fail("power domain index mismatch");
    }

    // Encode: domain set (USB on, new interface), voltage
    // query, temperature query, throttled poll with sticky
    // clear, clock-state query, in one buffer.
    let mut words = [0u32; 48];
    let used = {
        let mut buf = PropertyBuffer::new(&mut words).unwrap();
        if buf.set_domain_state(PowerDomain::Usb, true).is_err()
            || buf.get_voltage(VoltageId::Core).is_err()
            || buf.get_temperature(false).is_err()
            || buf.get_throttled(true).is_err()
            || buf.get_clock_state(ClockId::V3d).is_err()
            || buf.probe_domain_support().is_err()
        {
            return TestResult::Fail("property tag push failed");
        }
        buf.finish()
    };
    // Layout: header 2, then 5-word tags except the 4-word
    // throttled tag, then the end tag.
    if used != 2 + 5 * 5 + 4 + 1
        || words[2] != tag::SET_DOMAIN_STATE
        || words[5..7] != [7, 1]
        || words[7] != tag::GET_VOLTAGE
        || words[10..12] != [1, 0]
        || words[12] != tag::GET_TEMPERATURE
        || words[15..17] != [0, 0]
        || words[17] != tag::GET_THROTTLED
        || words[20] != Throttled::CLEAR_STICKY_REQUEST
        || words[21] != tag::GET_CLOCK_STATE
        || words[24..26] != [5, 0]
        || words[26] != tag::GET_DOMAIN_STATE
        || words[29..31] != [22, u32::MAX]
        || words[31] != TAG_END
    {
        return TestResult::Fail("property encode mismatch");
    }

    // Firmware answers (fixture values, not hardware claims):
    // USB on, core 0.85 V, 51.234 C, undervoltage occurred +
    // throttling now, V3D clock on, sentinel overwritten.
    words[6] = 1;
    words[11] = 850_000;
    words[16] = 51_234;
    words[20] = (1 << 16) | (1 << 2);
    words[25] = 1;
    words[30] = 1;
    firmware_answer(&mut words[..used]);
    if decode_domain_state(&words[..used], tag::SET_DOMAIN_STATE, PowerDomain::Usb) != Ok(true)
        || decode_domain_state(&words[..used], tag::SET_DOMAIN_STATE, PowerDomain::V3d)
            != Err(Error::IdMismatch { want: 11, got: 7 })
        || decode_voltage(&words[..used], tag::GET_VOLTAGE, VoltageId::Core) != Ok(850_000)
        || decode_voltage(&words[..used], tag::GET_VOLTAGE, VoltageId::SdramC)
            != Err(Error::IdMismatch { want: 2, got: 1 })
        || decode_temperature(&words[..used], tag::GET_TEMPERATURE) != Ok(51_234)
        || decode_clock_state(&words[..used], tag::GET_CLOCK_STATE, ClockId::V3d) != Ok(true)
        || decode_domain_support(&words[..used]) != Ok(true)
    {
        return TestResult::Fail("property decode mismatch");
    }
    match decode_throttled(&words[..used]) {
        Ok(t)
            if t.throttled()
                && t.undervoltage_occurred()
                && !t.undervoltage()
                && !t.arm_freq_capped()
                && !t.soft_temp_limit()
                && !t.throttling_occurred() => {}
        _ => return TestResult::Fail("throttled decode mismatch"),
    }

    // Old firmware: the sentinel comes back unchanged, and
    // a clock-state error bit is a refusal, not "off".
    words[30] = u32::MAX;
    if decode_domain_support(&words[..used]) != Ok(false) {
        return TestResult::Fail("domain support sentinel mismatch");
    }
    words[25] = 1 << 1;
    if decode_clock_state(&words[..used], tag::GET_CLOCK_STATE, ClockId::V3d)
        != Err(Error::ClockStateError(2))
    {
        return TestResult::Fail("clock state error bit accepted");
    }

    // Old-interface power state encodes the old index (USB
    // is 3 there, not 7) and decodes the raw state word.
    let mut words = [0u32; 12];
    let used = {
        let mut buf = PropertyBuffer::new(&mut words).unwrap();
        let usb = PowerDomain::Usb.old_firmware_index().unwrap();
        if buf.set_power_state(usb, true).is_err() {
            return TestResult::Fail("old power tag push failed");
        }
        buf.finish()
    };
    if words[5..7] != [3, 1] {
        return TestResult::Fail("old power encode mismatch");
    }
    firmware_answer(&mut words[..used]);
    if decode_power_state(&words[..used], tag::SET_POWER_STATE, 3) != Ok(1)
        || decode_power_state(&words[..used], tag::SET_POWER_STATE, 7)
            != Err(Error::IdMismatch { want: 7, got: 3 })
    {
        return TestResult::Fail("old power decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/bcm2835_mbox",
    smoke_mbox_firmware_power_thermal_voltage
);
