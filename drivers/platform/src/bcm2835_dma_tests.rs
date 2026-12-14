// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: channel allocation, CB chain building,
//! and the start/ack/terminate register sequences against
//! a register model, and DT discovery against a Pi 4
//! shaped tree (Linux `bcm2711.dtsi` node values).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// A DMA register model: sparse word store, every write
/// logged for the sequence assertions.
#[derive(Debug)]
struct Model {
    inner: IrqSafeSpinLock<ModelInner>,
}

// Manual `Default`: `IrqSafeSpinLock` has no `Default` impl.
impl Default for Model {
    fn default() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(ModelInner::default()),
        }
    }
}

#[derive(Debug, Default)]
struct ModelInner {
    regs: Vec<(usize, u32)>,
    writes: Vec<(usize, u32)>,
}

impl Model {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Program a register as hardware would report it
    /// (no write log entry).
    fn preset(&self, off: usize, val: u32) {
        let mut inner = self.inner.lock();
        match inner.regs.iter_mut().find(|(o, _)| *o == off) {
            Some(slot) => slot.1 = val,
            None => inner.regs.push((off, val)),
        }
    }

    fn writes(&self) -> Vec<(usize, u32)> {
        self.inner.lock().writes.clone()
    }

    fn clear_writes(&self) {
        self.inner.lock().writes.clear();
    }
}

struct Shared(Arc<Model>);

impl DmaIo for Shared {
    fn read32(&self, off: usize) -> u32 {
        self.0
            .inner
            .lock()
            .regs
            .iter()
            .find(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }

    fn write32(&self, off: usize, val: u32) {
        let mut inner = self.0.inner.lock();
        inner.writes.push((off, val));
        match inner.regs.iter_mut().find(|(o, _)| *o == off) {
            Some(slot) => slot.1 = val,
            None => inner.regs.push((off, val)),
        }
    }
}

/// All 15 channels available, 4..=10 lite — the full-mask
/// fixture (the Pi tree's firmware-reserved mask is the
/// DT smoke's).
fn engine(model: &Arc<Model>) -> Engine<Shared> {
    Engine::new(Shared(model.clone()), 0x7fff, 0x07f0)
}

fn smoke_dma_channel_allocation() -> TestResult {
    let model = Model::new();
    let e = engine(&model);
    // Preferring lite takes the lowest lite channel;
    // preferring normal takes channel 0. Each claim sets
    // the global ENABLE bit, then resets the channel.
    let lite = match e.request_channel(true) {
        Ok(chan) => chan,
        Err(_) => return TestResult::Fail("lite request"),
    };
    if lite
        != (Channel {
            index: 4,
            lite: true,
        })
    {
        return TestResult::Fail("lowest lite channel first");
    }
    let normal = match e.request_channel(false) {
        Ok(chan) => chan,
        Err(_) => return TestResult::Fail("normal request"),
    };
    if normal
        != (Channel {
            index: 0,
            lite: false,
        })
    {
        return TestResult::Fail("lowest normal channel first");
    }
    if model.writes()
        != alloc::vec![
            (REG_ENABLE, 1 << 4),
            (4 * CHANNEL_STRIDE + REG_CS, CS_RESET),
            (REG_ENABLE, (1 << 4) | 1),
            (REG_CS, CS_RESET),
        ]
    {
        return TestResult::Fail("enable+reset write sequence");
    }
    if e.claimed_mask() != (1 << 4) | 1 {
        return TestResult::Fail("claimed mask tracks claims");
    }
    // Exhaust the rest: 13 more claims fill all 15, then
    // both preferences refuse.
    for _ in 0..13 {
        if e.request_channel(false).is_err() {
            return TestResult::Fail("exhaustion claims must succeed");
        }
    }
    if e.claimed_mask() != 0x7fff {
        return TestResult::Fail("all channels claimed");
    }
    if e.request_channel(true) != Err(DmaError::NoChannel)
        || e.request_channel(false) != Err(DmaError::NoChannel)
    {
        return TestResult::Fail("exhausted engine must refuse");
    }
    // Release recycles: channel 0 comes back as the lowest
    // normal channel.
    e.release(normal);
    if e.claimed_mask() != 0x7fff & !1 {
        return TestResult::Fail("release unclaims");
    }
    if e.request_channel(false) != Ok(normal) {
        return TestResult::Fail("released channel is recycled");
    }
    // A mask naming only bit 15 names no channel at all:
    // bits at or above MAX_CHANNELS are masked off.
    let model2 = Model::new();
    let e2 = Engine::new(Shared(model2), 1 << 15, 1 << 15);
    if e2.channel_mask() != 0
        || e2.request_channel(true) != Err(DmaError::NoChannel)
        || e2.request_channel(false) != Err(DmaError::NoChannel)
    {
        return TestResult::Fail("bit-15-only mask has no channels");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_dma", smoke_dma_channel_allocation);

fn smoke_dma_scatter_chain() -> TestResult {
    // Memory to the PCM TX FIFO, two segments.
    let config = Config {
        direction: Direction::MemToDev,
        dreq: dreq::PCM_TX,
        wide: false,
    };
    let segments = [
        Segment {
            src: 0x1000_0000,
            dst: 0x7e20_3004,
            length: 256,
        },
        Segment {
            src: 0x1000_1000,
            dst: 0x7e20_3004,
            length: 128,
        },
    ];
    let cb_bus = 0x2000_0000;
    let chain = match build_scatter(config, &segments, cb_bus, false) {
        Ok(chain) => chain,
        Err(_) => return TestResult::Fail("scatter build"),
    };
    if chain.len() != 2 {
        return TestResult::Fail("one CB per segment");
    }
    let first = chain[0].words;
    let info = TI_WAIT_RESP | TI_NO_WIDE_BURSTS | TI_SRC_INC | TI_DEST_DREQ | (dreq::PCM_TX << 16);
    if first[0] != info {
        return TestResult::Fail("mem-to-dev info word: permap+dest_dreq+src_inc");
    }
    if first[0] & TI_DEST_INC != 0 || first[0] & TI_INTEN != 0 {
        return TestResult::Fail("no dest_inc, no interrupt on first block");
    }
    if first[1] != segments[0].src
        || first[2] != segments[0].dst
        || first[3] != segments[0].length
        || first[4] != 0
        || first[6] != 0
        || first[7] != 0
    {
        return TestResult::Fail("first CB fields, stride/pad zero");
    }
    if first[5] != cb_bus + CB_SIZE {
        return TestResult::Fail("first CB links to the second");
    }
    let last = chain[1].words;
    if last[0] != info | TI_INTEN {
        return TestResult::Fail("interrupt on the last block only");
    }
    if last[5] != 0 {
        return TestResult::Fail("scatter chain terminates with next=0");
    }
    // Memory-to-memory: both sides increment, no DREQ or
    // permap even if a dreq was named.
    let m2m = build_scatter(
        Config {
            direction: Direction::MemToMem,
            dreq: dreq::PCM_TX,
            wide: false,
        },
        &segments[..1],
        cb_bus,
        false,
    );
    match m2m {
        Ok(chain)
            if chain[0].words[0]
                == TI_WAIT_RESP | TI_NO_WIDE_BURSTS | TI_SRC_INC | TI_DEST_INC | TI_INTEN => {}
        _ => return TestResult::Fail("mem-to-mem info word"),
    }
    // Refusals: empty, zero-length, lite-too-long (fine on
    // a normal channel), over the normal limit, unaligned.
    if build_scatter(config, &[], cb_bus, false) != Err(DmaError::Empty) {
        return TestResult::Fail("empty segment list refused");
    }
    let zero = [Segment {
        src: 0x1000_0000,
        dst: 0x7e20_3004,
        length: 0,
    }];
    if build_scatter(config, &zero, cb_bus, false) != Err(DmaError::Empty) {
        return TestResult::Fail("zero-length segment refused");
    }
    let long = [Segment {
        src: 0x1000_0000,
        dst: 0x7e20_3004,
        length: MAX_LITE_LENGTH + 1,
    }];
    if build_scatter(config, &long, cb_bus, true) != Err(DmaError::TooLong) {
        return TestResult::Fail("lite length limit enforced");
    }
    if build_scatter(config, &long, cb_bus, false).is_err() {
        return TestResult::Fail("same length fits a normal channel");
    }
    let huge = [Segment {
        src: 0x1000_0000,
        dst: 0x7e20_3004,
        length: MAX_LENGTH + 1,
    }];
    if build_scatter(config, &huge, cb_bus, false) != Err(DmaError::TooLong) {
        return TestResult::Fail("normal length limit enforced");
    }
    let unaligned_src = [Segment {
        src: 0x1000_0002,
        dst: 0x7e20_3004,
        length: 16,
    }];
    let unaligned_dst = [Segment {
        src: 0x1000_0000,
        dst: 0x7e20_3006,
        length: 16,
    }];
    if build_scatter(config, &unaligned_src, cb_bus, false) != Err(DmaError::Unaligned)
        || build_scatter(config, &unaligned_dst, cb_bus, false) != Err(DmaError::Unaligned)
    {
        return TestResult::Fail("unaligned addresses refused");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_dma", smoke_dma_scatter_chain);

fn smoke_dma_cyclic_and_start() -> TestResult {
    // PCM RX FIFO to memory, wide, two-period ring.
    let config = Config {
        direction: Direction::DevToMem,
        dreq: dreq::PCM_RX,
        wide: true,
    };
    let segments = [
        Segment {
            src: 0x7e20_3004,
            dst: 0x1000_0000,
            length: 512,
        },
        Segment {
            src: 0x7e20_3004,
            dst: 0x1000_0200,
            length: 512,
        },
    ];
    let cb_bus = 0x2000_0000;
    let chain = match build_cyclic(config, &segments, cb_bus, true) {
        Ok(chain) => chain,
        Err(_) => return TestResult::Fail("cyclic build"),
    };
    let info = TI_WAIT_RESP
        | TI_NO_WIDE_BURSTS
        | TI_INTEN
        | TI_SRC_WIDTH
        | TI_DEST_WIDTH
        | TI_DEST_INC
        | TI_SRC_DREQ
        | (dreq::PCM_RX << 16);
    if chain[0].words[0] != info || chain[1].words[0] != info {
        return TestResult::Fail("cyclic info: src_dreq+widths, interrupt every block");
    }
    if chain[0].words[0] & TI_SRC_INC != 0 {
        return TestResult::Fail("no src_inc from a FIFO");
    }
    if chain[0].words[5] != cb_bus + CB_SIZE || chain[1].words[5] != cb_bus {
        return TestResult::Fail("cyclic chain loops back to the first block");
    }
    // Start sequence on lite channel 4, exact writes.
    let model = Model::new();
    let e = engine(&model);
    let chan = match e.request_channel(true) {
        Ok(chan) => chan,
        Err(_) => return TestResult::Fail("lite request for start"),
    };
    let off = chan.index as usize * CHANNEL_STRIDE;
    model.clear_writes();
    if e.start(chan, cb_bus).is_err() {
        return TestResult::Fail("start");
    }
    if model.writes()
        != alloc::vec![
            (off + REG_CS, CS_END | CS_INT),
            (off + REG_CONBLK_AD, cb_bus),
            (
                off + REG_CS,
                CS_ACTIVE | CS_WAIT_OUTSTANDING | (8 << 16) | (15 << 20),
            ),
        ]
    {
        return TestResult::Fail("start write sequence");
    }
    // Already active: Busy, and nothing is written.
    model.preset(off + REG_CS, CS_ACTIVE | CS_INT);
    model.preset(off + REG_DEBUG, 0x1234);
    let before = model.writes().len();
    if e.start(chan, cb_bus) != Err(DmaError::Busy) || model.writes().len() != before {
        return TestResult::Fail("active channel start refused untouched");
    }
    // Status: active with no DREQ reads paused; DEBUG
    // passes through.
    let status = e.status(chan);
    if !status.active
        || status.end
        || !status.interrupt
        || !status.paused
        || status.error
        || status.debug != 0x1234
    {
        return TestResult::Fail("status bits from CS+DEBUG");
    }
    model.preset(off + REG_CS, CS_ACTIVE | CS_DREQ | CS_END | CS_ERROR);
    let status = e.status(chan);
    if !status.end || !status.error || status.paused {
        return TestResult::Fail("dreq asserted is not paused");
    }
    // Acknowledge: INT cleared in CS with ACTIVE kept,
    // channel bit cleared in INT_STATUS.
    model.preset(off + REG_CS, CS_ACTIVE | CS_INT);
    model.clear_writes();
    e.ack_interrupt(chan);
    if model.writes()
        != alloc::vec![
            (off + REG_CS, CS_ACTIVE | CS_INT),
            (REG_INT_STATUS, 1 << chan.index),
        ]
    {
        return TestResult::Fail("ack write sequence");
    }
    // Terminate an active channel: abort, then CS=0.
    model.clear_writes();
    e.terminate(chan);
    if model.writes()
        != alloc::vec![
            (off + REG_CS, CS_ACTIVE | CS_INT | CS_ABORT),
            (off + REG_CS, 0),
        ]
    {
        return TestResult::Fail("terminate ends with CS=0");
    }
    if e.status(chan).active {
        return TestResult::Fail("terminated channel is inactive");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_dma", smoke_dma_cyclic_and_start);

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// A Pi 4 shaped tree: DMA under `/soc` behind `ranges`,
/// with the BCM2711 channel masks.
fn pi_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000]);
    let dma_reg = be(&[0x7e00_7000, 0xf00]);
    let dma_phandle = be(&[0xc010]);
    let channel_mask = be(&[0x7f35]);
    let lite_mask = be(&[0x07f0]);
    // Two GIC specifiers (3 cells each).
    let interrupts = be(&[0, 16, 4, 0, 17, 4]);
    let soc_children = [TreeNode {
        name: "dma@7e007000",
        props: &[
            ("compatible", b"brcm,bcm2835-dma\0"),
            ("reg", &dma_reg[..]),
            ("#dma-cells", &one[..]),
            ("phandle", &dma_phandle[..]),
            ("brcm,dma-channel-mask", &channel_mask[..]),
            ("brcm,dma-lite-channel-mask", &lite_mask[..]),
            ("interrupts", &interrupts[..]),
        ],
        children: &[],
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "soc",
            props: &[
                ("#address-cells", &one[..]),
                ("#size-cells", &one[..]),
                ("ranges", &soc_ranges[..]),
            ],
            children: &soc_children,
        }],
    )
}

fn smoke_dma_dt_parse_pi4() -> TestResult {
    let blob = pi_tree();
    let node = match find_dt(&blob) {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("pi4 dma node must parse"),
    };
    if node.path != "/soc/dma@7e007000"
        || node.reg != 0xfe00_7000
        || node.reg_size != 0xf00
        || node.phandle != 0xc010
        || node.channel_mask != 0x7f35
        || node.lite_mask != 0x07f0
        || node.interrupts != 2
    {
        return TestResult::Fail("pi4 dma dt fields");
    }
    // A tree without the node declines cleanly.
    let bare = build_rooted(&[], &[]);
    if find_dt(&bare) != Err(DtError::NotFound) {
        return TestResult::Fail("missing node must be NotFound");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/bcm2835_dma", smoke_dma_dt_parse_pi4);
