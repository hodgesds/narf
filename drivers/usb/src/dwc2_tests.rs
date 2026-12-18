// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: core identification and FIFO validation
//! against a register model, and DT discovery against a
//! Pi-shaped tree (Linux `bcm283x.dtsi` node shape; the
//! firmware DT's FIFO sizes and GIC specifiers).

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// A DWC2 register model: sparse word store, writes logged.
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
}

struct Shared(Arc<Model>);

impl Dwc2Io for Shared {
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

/// `GHWCFG2` for a host-capable core: 8 host channels (field
/// 7), 8 device endpoints (field 7), internal DMA (2),
/// dynamic FIFO, HNP/SRP capable (op mode 0).
const HWCFG2_PI: u32 = (7 << 14) | (7 << 10) | (1 << 19) | (2 << 3);
/// `GHWCFG3` with the BCM2835 DFIFO depth of 4096 words.
const HWCFG3_PI: u32 = 4096 << 16;

fn smoke_dwc2_identify_and_refusals() -> TestResult {
    let model = Model::new();
    // A DWC2 core id (0x4f542xxx family), global interrupts
    // currently enabled alongside an unrelated AHB bit.
    model.preset(regs::GSNPSID, 0x4f54_280a);
    model.preset(regs::GHWCFG2, HWCFG2_PI);
    model.preset(regs::GHWCFG3, HWCFG3_PI);
    model.preset(regs::GAHBCFG, (1 << 5) | GAHBCFG_GLBL_INTR_EN);
    let core = match identify(&Shared(model.clone())) {
        Ok(core) => core,
        Err(_) => return TestResult::Fail("dwc2 core must identify"),
    };
    if core.host_channels != 8
        || core.dev_endpoints != 8
        || core.architecture != 2
        || !core.dynamic_fifo
        || core.dfifo_depth_words != 4096
        || !core.host_capable()
    {
        return TestResult::Fail("hwcfg decode");
    }
    // The only write masks the global interrupt enable and
    // preserves every other AHB bit.
    if model.writes() != alloc::vec![(regs::GAHBCFG, 1 << 5)] {
        return TestResult::Fail("identify masks global irq only");
    }
    // A non-DWC2 id is refused before any write.
    let alien = Model::new();
    alien.preset(regs::GSNPSID, 0x1234_5678);
    if identify(&Shared(alien.clone())) != Err(Dwc2Error::NotDwc2) || !alien.writes().is_empty() {
        return TestResult::Fail("alien core refused untouched");
    }
    // A device-only op mode (4) is not host-capable, and a
    // peripheral tree is declined while host/otg force host.
    let dev_only = decode_core(0x4f54_3000, (7 << 14) | 4, HWCFG3_PI);
    if !matches!(dev_only, Ok(c) if !c.host_capable()) {
        return TestResult::Fail("device-only op mode");
    }
    if force_mode_bits(DrMode::Host) != Ok(GUSBCFG_FORCEHOSTMODE)
        || force_mode_bits(DrMode::Otg) != Ok(GUSBCFG_FORCEHOSTMODE)
        || force_mode_bits(DrMode::Peripheral) != Err(Dwc2Error::PeripheralOnly)
    {
        return TestResult::Fail("force mode decision");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_identify_and_refusals);

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// A Pi-shaped tree: DWC2 under `/soc` behind `ranges`, with
/// the firmware DT's FIFO sizes (RX 558, NP-TX 32, TX
/// 512x5 + 256x2 words) and two GIC specifiers.
fn pi_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[0x7e00_0000, 0, 0xfe00_0000, 0x0180_0000]);
    let usb_reg = be(&[0x7e98_0000, 0x1_0000]);
    let interrupts = be(&[0, 73, 4, 0, 40, 4]);
    let rx = be(&[558]);
    let np_tx = be(&[32]);
    let tx = be(&[512, 512, 512, 512, 512, 256, 256]);
    let soc_children = [TreeNode {
        name: "usb@7e980000",
        props: &[
            ("compatible", b"brcm,bcm2835-usb\0"),
            ("reg", &usb_reg[..]),
            ("interrupts", &interrupts[..]),
            ("dr_mode", b"otg\0"),
            ("g-rx-fifo-size", &rx[..]),
            ("g-np-tx-fifo-size", &np_tx[..]),
            ("g-tx-fifo-size", &tx[..]),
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

fn smoke_dwc2_dt_parse_and_fifo_plan() -> TestResult {
    let blob = pi_tree();
    let node = match find_dt(&blob) {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("pi dwc2 node must parse"),
    };
    if node.path != "/soc/usb@7e980000"
        || node.reg != 0xfe98_0000
        || node.reg_size != 0x1_0000
        || node.interrupts != [0, 73, 4]
        || node.interrupt_cells != 6
        || node.dr_mode != DrMode::Otg
        || node.rx_fifo_words != Some(558)
        || node.np_tx_fifo_words != Some(32)
        || node.tx_fifo_count != 7
        || node.tx_fifo_words[..7] != [512, 512, 512, 512, 512, 256, 256]
    {
        return TestResult::Fail("pi dwc2 dt fields");
    }
    let core = match decode_core(0x4f54_280a, HWCFG2_PI, HWCFG3_PI) {
        Ok(core) => core,
        Err(_) => return TestResult::Fail("core decode for fifo plan"),
    };
    let plan = match fifo_plan(&node, &core) {
        Ok(Some(plan)) => plan,
        _ => return TestResult::Fail("pi fifo partition must plan"),
    };
    // 558 + 32 + 3072 = 3662 words, inside the 4096 DFIFO;
    // NP-TX starts after RX, TX FIFOs after both.
    if plan.total_words != 3662
        || plan.grxfsiz != 558
        || plan.gnptxfsiz != (32 | (558 << 16))
        || plan.tx_start_words[0] != 590
        || plan.tx_start_words[6] != 590 + 5 * 512 + 256
    {
        return TestResult::Fail("fifo plan encodings");
    }
    // The same partition against a smaller DFIFO overflows,
    // and a tree stating no sizes plans nothing.
    let small = CoreInfo {
        dfifo_depth_words: 1024,
        ..core
    };
    if fifo_plan(&node, &small) != Err(Dwc2Error::FifoOverflow) {
        return TestResult::Fail("fifo overflow refused");
    }
    let bare_node = DtUsb {
        rx_fifo_words: None,
        ..node.clone()
    };
    if fifo_plan(&bare_node, &core) != Ok(None) {
        return TestResult::Fail("unstated fifo sizes plan nothing");
    }
    // A tree without the node declines cleanly.
    let bare = build_rooted(&[], &[]);
    if find_dt(&bare) != Err(Dwc2Error::NotFound) {
        return TestResult::Fail("missing node must be NotFound");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_dt_parse_and_fifo_plan);

fn smoke_dwc2_host_init_and_channels() -> TestResult {
    let blob = pi_tree();
    let node = match find_dt(&blob) {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("pi node for host init"),
    };
    let core = match decode_core(0x4f54_280a, HWCFG2_PI, HWCFG3_PI) {
        Ok(core) => core,
        Err(_) => return TestResult::Fail("core for host init"),
    };
    let plan = match fifo_plan(&node, &core) {
        Ok(Some(plan)) => plan,
        _ => return TestResult::Fail("plan for host init"),
    };
    // Periodic TX is the first stated TX FIFO: 512 words
    // starting after RX+NP-TX (590).
    if plan.hptxfsiz != Some(512 | (590 << 16)) {
        return TestResult::Fail("hptxfsiz encoding");
    }
    let model = Model::new();
    model.preset(regs::GUSBCFG, GUSBCFG_FORCEDEVMODE | (1 << 3));
    model.preset(regs::GAHBCFG, GAHBCFG_GLBL_INTR_EN);
    let mut host = match host_init(&Shared(model.clone()), &node, &core, Some(&plan)) {
        Ok(host) => host,
        Err(_) => return TestResult::Fail("host init must succeed"),
    };
    let writes = model.writes();
    // Force-host set, force-device cleared, unrelated bits
    // preserved; FIFO partition programmed; every irq
    // level masked.
    if writes[0] != (regs::GUSBCFG, GUSBCFG_FORCEHOSTMODE | (1 << 3))
        || !writes.contains(&(regs::GRXFSIZ, 558))
        || !writes.contains(&(regs::GNPTXFSIZ, 32 | (558 << 16)))
        || !writes.contains(&(regs::HPTXFSIZ, 512 | (590 << 16)))
        || !writes.contains(&(regs::GAHBCFG, 0))
        || !writes.contains(&(regs::GINTMSK, 0))
        || !writes.contains(&(regs::HAINTMSK, 0))
    {
        return TestResult::Fail("host init programming");
    }
    // All 8 channels halt-requested and masked.
    for ch in 0..8u8 {
        if !writes.contains(&(regs::hc(ch, regs::HCCHAR), hcchar::CHDIS | hcchar::CHENA))
            || !writes.contains(&(regs::hc(ch, regs::HCINTMSK), 0))
            || !writes.contains(&(regs::hc(ch, regs::HCINT), hcint::ALL))
        {
            return TestResult::Fail("channel halt/mask");
        }
    }
    // Refusals write nothing: no FIFO plan, and a
    // device-only core.
    let bare = Model::new();
    if host_init(&Shared(bare.clone()), &node, &core, None) != Err(Dwc2Error::NoFifoPlan)
        || !bare.writes().is_empty()
    {
        return TestResult::Fail("no fifo plan refused untouched");
    }
    let dev_only = CoreInfo { op_mode: 4, ..core };
    if host_init(&Shared(bare.clone()), &node, &dev_only, Some(&plan))
        != Err(Dwc2Error::NotHostCapable)
        || !bare.writes().is_empty()
    {
        return TestResult::Fail("device-only refused untouched");
    }
    // Allocator: first-fit, exhaustion, double-free.
    let mut pool = ChannelPool::new(2);
    if pool.alloc() != Some(0) || pool.alloc() != Some(1) || pool.alloc().is_some() {
        return TestResult::Fail("pool alloc/exhaust");
    }
    if !pool.free(0) || pool.free(0) || pool.free(2) || pool.alloc() != Some(0) {
        return TestResult::Fail("pool free/realloc");
    }
    if host.channels.alloc() != Some(0) || host.channels.in_use() != 1 {
        return TestResult::Fail("host pool sized from hwcfg");
    }
    // Channel codec: bulk IN ep2, addr 5, 512 MPS.
    let cfg = ChannelConfig {
        dev_addr: 5,
        ep_num: 2,
        ep_in: true,
        ep_type: EpType::Bulk,
        max_packet: 512,
        multi_count: 1,
        low_speed: false,
        odd_frame: false,
    };
    let expect_hcchar = 512 | (2 << 11) | hcchar::EPDIR_IN | (2 << 18) | (1 << 20) | (5 << 22);
    if cfg.hcchar() != Ok(expect_hcchar) {
        return TestResult::Fail("hcchar encoding");
    }
    let xfer = TransferSize {
        size: 1024,
        packets: 2,
        pid: Pid::Data1,
    };
    if xfer.hctsiz() != Ok(1024 | (2 << 19) | (2 << 29)) {
        return TestResult::Fail("hctsiz encoding");
    }
    // Out-of-field parameters refuse, and program_channel
    // writes HCTSIZ before the enabling HCCHAR.
    if (ChannelConfig {
        dev_addr: 128,
        ..cfg
    })
    .hcchar()
        != Err(Dwc2Error::BadChannel)
        || (TransferSize { packets: 0, ..xfer }).hctsiz() != Err(Dwc2Error::BadChannel)
    {
        return TestResult::Fail("bad channel params refused");
    }
    let prog = Model::new();
    if program_channel(&Shared(prog.clone()), 0, &cfg, &xfer).is_err() {
        return TestResult::Fail("program channel");
    }
    let pw = prog.writes();
    if pw.len() != 4
        || pw[2] != (regs::hc(0, regs::HCTSIZ), 1024 | (2 << 19) | (2 << 29))
        || pw[3] != (regs::hc(0, regs::HCCHAR), expect_hcchar | hcchar::CHENA)
    {
        return TestResult::Fail("program channel order");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_host_init_and_channels);

fn smoke_dwc2_hprt_root_port() -> TestResult {
    // Decode: connected+enabled+powered, FS, connect-detect pending.
    let raw = hprt::PRTCONNSTS
        | hprt::PRTCONNDET
        | hprt::PRTENA
        | hprt::PRTPWR
        | (1 << hprt::PRTSPD_SHIFT);
    let port = RootPort::decode(raw);
    if !port.connected
        || !port.connect_detected
        || !port.enabled
        || !port.powered
        || port.overcurrent
        || port.speed != PortSpeed::Full
        || RootPort::decode(3 << hprt::PRTSPD_SHIFT).speed != PortSpeed::Reserved
    {
        return TestResult::Fail("hprt decode");
    }
    // Power/reset writes never write W1C bits back as read.
    let model = Model::new();
    model.preset(regs::HPRT, hprt::W1C | hprt::PRTCONNSTS);
    let io = Shared(model.clone());
    root_port_power(&io, true);
    root_port_reset_begin(&io);
    root_port_reset_end(&io);
    let writes = model.writes();
    if writes.len() != 3
        || writes.iter().any(|(_, v)| v & hprt::W1C != 0)
        || writes[0].1 & hprt::PRTPWR == 0
        || writes[1].1 & hprt::PRTRST == 0
        || writes[2].1 & hprt::PRTRST != 0
        || writes[2].1 & hprt::PRTPWR == 0
    {
        return TestResult::Fail("hprt power/reset sequencing");
    }
    // Clearing changes writes exactly the requested W1C bits.
    root_port_clear_changes(&io, hprt::PRTCONNDET | hprt::PRTPWR);
    let last = model.writes().pop().map(|(_, v)| v).unwrap_or(0);
    if last & hprt::W1C != hprt::PRTCONNDET {
        return TestResult::Fail("hprt clear changes");
    }
    // Power off drops reset/suspend with the rail.
    model.preset(regs::HPRT, hprt::PRTPWR | hprt::PRTRST | hprt::PRTSUSP);
    root_port_power(&io, false);
    let off = model.writes().pop().map(|(_, v)| v).unwrap_or(u32::MAX);
    if off & (hprt::PRTPWR | hprt::PRTRST | hprt::PRTSUSP) != 0 {
        return TestResult::Fail("hprt power off");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_hprt_root_port);

fn smoke_dwc2_pio_fifo() -> TestResult {
    // RX status decode: ch2, 64 bytes, DATA1, IN data, frame 9.
    let raw = 2 | (64 << 4) | (2 << 15) | (2 << 17) | (9 << 21);
    let st = RxStatus::decode(raw);
    if st.channel != 2
        || st.byte_count != 64
        || st.dpid != 2
        || st.pkt_status != RxPktStatus::InData
        || st.frame != 9
        || RxStatus::decode(3 << 17).pkt_status != RxPktStatus::InXferComplete
        || RxStatus::decode(5 << 17).pkt_status != RxPktStatus::DataToggleError
        || RxStatus::decode(6 << 17).pkt_status != RxPktStatus::ChannelHalted
        || RxStatus::decode(1 << 17).pkt_status != RxPktStatus::Reserved(1)
    {
        return TestResult::Fail("grxsts decode");
    }
    // TX space decode + fit check (words and queue entry).
    let tx = TxFifoStatus::decode(128 | (4 << 16) | (0x21 << 24));
    if tx.fifo_words_free != 128
        || tx.queue_entries_free != 4
        || tx.queue_top != 0x21
        || !tx.fits(512)
        || tx.fits(513)
        || TxFifoStatus::decode(128).fits(4)
    {
        return TestResult::Fail("tx fifo status");
    }
    let model = Model::new();
    model.preset(regs::GRXSTSR, raw);
    model.preset(regs::GRXSTSP, raw);
    model.preset(regs::GNPTXSTS, 128 | (4 << 16));
    model.preset(regs::HPTXSTS, 32 | (2 << 16));
    model.preset(regs::dfifo(2), 0x4433_2211);
    let io = Shared(model.clone());
    if rx_status_peek(&io) != st
        || rx_status_pop(&io) != st
        || np_tx_status(&io).fifo_words_free != 128
        || periodic_tx_status(&io).fifo_words_free != 32
    {
        return TestResult::Fail("fifo status reads");
    }
    // IN packet drain: little-endian words, tail discarded.
    let mut buf = [0u8; 6];
    if read_packet(&io, 2, &mut buf).is_err() || buf != [0x11, 0x22, 0x33, 0x44, 0x11, 0x22] {
        return TestResult::Fail("read packet");
    }
    // OUT packet push: whole words, tail zero-padded, one
    // window address per channel.
    if write_packet(&io, 1, &[1, 2, 3, 4, 5]).is_err() {
        return TestResult::Fail("write packet");
    }
    let writes = model.writes();
    if writes != alloc::vec![(regs::dfifo(1), 0x0403_0201), (regs::dfifo(1), 0x0000_0005),]
        || regs::dfifo(1) != 0x2000
        || write_packet(&io, 16, &[0]).is_ok()
        || read_packet(&io, 16, &mut buf).is_ok()
    {
        return TestResult::Fail("write packet words");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_pio_fifo);

fn smoke_dwc2_hcint_completion() -> TestResult {
    use ChannelCompletion::*;
    let cases = [
        (0, Pending(0)),
        (hcint::NAK, Pending(hcint::NAK)),
        (hcint::NYET | hcint::ACK, Pending(hcint::NYET | hcint::ACK)),
        (hcint::XFERCOMPL | hcint::CHHLTD, Complete),
        (hcint::STALL | hcint::CHHLTD, Stall),
        // Error and stall both win over a coincident XFERCOMPL.
        (
            hcint::XFERCOMPL | hcint::XACTERR,
            Error(hcint::XFERCOMPL | hcint::XACTERR),
        ),
        (hcint::STALL | hcint::XFERCOMPL, Stall),
        (hcint::CHHLTD, Halted(hcint::CHHLTD)),
    ];
    for (raw, want) in cases {
        if ChannelCompletion::decode(raw) != want {
            return TestResult::Fail("HCINT decode wrong");
        }
    }
    // Polled half against the register model: pending leaves
    // HCINT untouched, terminal clears it (W1C write logged).
    let model = Model::new();
    let io = Shared(model.clone());
    model.preset(regs::hc(2, regs::HCINT), hcint::NAK);
    if poll_channel_completion(&io, 2) != Ok(Pending(hcint::NAK)) {
        return TestResult::Fail("pending poll wrong");
    }
    if !model.writes().is_empty() {
        return TestResult::Fail("pending poll cleared HCINT");
    }
    model.preset(regs::hc(2, regs::HCINT), hcint::XFERCOMPL | hcint::CHHLTD);
    if poll_channel_completion(&io, 2) != Ok(Complete) {
        return TestResult::Fail("complete poll wrong");
    }
    if model.writes() != [(regs::hc(2, regs::HCINT), hcint::ALL)] {
        return TestResult::Fail("terminal poll did not clear HCINT");
    }
    if poll_channel_completion(&io, 16) != Err(Dwc2Error::BadChannel) {
        return TestResult::Fail("bad channel accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_hcint_completion);

fn smoke_dwc2_enumeration_codec() -> TestResult {
    // Setup packets on the wire (USB 2.0 §9.3/§9.4).
    if SetupPacket::get_descriptor(DESC_DEVICE, 0, 18).to_bytes()
        != [0x80, 6, 0x00, 0x01, 0, 0, 18, 0]
    {
        return TestResult::Fail("GET_DESCRIPTOR setup packet wrong");
    }
    if SetupPacket::set_address(0).is_some() || SetupPacket::set_address(128).is_some() {
        return TestResult::Fail("SET_ADDRESS accepted an illegal address");
    }
    if SetupPacket::set_address(5).map(|p| p.to_bytes()) != Some([0x00, 5, 5, 0, 0, 0, 0, 0]) {
        return TestResult::Fail("SET_ADDRESS setup packet wrong");
    }
    // A Pi-shaped device descriptor decodes; corrupt ones refuse.
    let desc: [u8; 18] = [
        18, 1, 0x00, 0x02, 0, 0, 0, 64, 0x6b, 0x1d, 0x02, 0x00, 0x00, 0x01, 1, 2, 0, 1,
    ];
    match decode_device_descriptor(&desc) {
        Ok(d) if d.max_packet_size0 == 64 && d.vendor_id == 0x1d6b && d.num_configurations == 1 => {
        }
        _ => return TestResult::Fail("device descriptor decode wrong"),
    }
    let mut bad = desc;
    bad[7] = 7;
    if decode_device_descriptor(&bad).is_ok() {
        return TestResult::Fail("illegal bMaxPacketSize0 accepted");
    }
    bad = desc;
    bad[17] = 0;
    if decode_device_descriptor(&bad).is_ok() {
        return TestResult::Fail("zero-configuration device accepted");
    }
    if decode_device_descriptor(&desc[..8]).is_ok() {
        return TestResult::Fail("short descriptor accepted as full");
    }
    let plan = enumeration_plan(5);
    if plan.map(|p| p[3]) != Some(EnumStep::SetAddress(5)) || enumeration_plan(0).is_some() {
        return TestResult::Fail("enumeration plan wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_enumeration_codec);

/// A scripted USB device behind the register model: setup
/// packets written to the DFIFO queue the descriptor bytes the
/// next IN stage drains; every enabled channel completes.
struct ScriptDev {
    inner: IrqSafeSpinLock<ScriptInner>,
}
#[derive(Default)]
struct ScriptInner {
    hprt: u32,
    hcint: u32,
    rx_queue: Vec<u8>,
    rx_status: u32,
    setup: Vec<u8>,
    setups_seen: Vec<[u8; 8]>,
    address: u8,
    configured: u8,
}
const SCRIPT_DESC: [u8; 18] = [
    18, 1, 0x00, 0x02, 0, 0, 0, 64, 0x6b, 0x1d, 0x02, 0x00, 0x00, 0x01, 1, 2, 0, 1,
];
const SCRIPT_CFG: [u8; 9] = [9, 2, 32, 0, 1, 1, 0, 0x80, 50];
impl Dwc2Io for ScriptDev {
    fn read32(&self, off: usize) -> u32 {
        let mut inner = self.inner.lock();
        if off == regs::HPRT {
            inner.hprt
        } else if off == regs::GNPTXSTS {
            128 | (4 << 16)
        } else if off == regs::GRXSTSR || off == regs::GRXSTSP {
            if off == regs::GRXSTSP {
                let st = inner.rx_status;
                inner.rx_status = 0;
                st
            } else {
                inner.rx_status
            }
        } else if off == regs::hc(0, regs::HCINT) {
            inner.hcint
        } else if off == regs::dfifo(0) {
            let mut word = [0u8; 4];
            for b in word.iter_mut() {
                if !inner.rx_queue.is_empty() {
                    *b = inner.rx_queue.remove(0);
                }
            }
            u32::from_le_bytes(word)
        } else {
            0
        }
    }
    fn write32(&self, off: usize, val: u32) {
        let mut inner = self.inner.lock();
        if off == regs::HPRT {
            // Power/reset writes: device stays connected+enabled,
            // full-speed, once powered.
            inner.hprt = hprt::PRTCONNSTS
                | hprt::PRTENA
                | (val & (hprt::PRTPWR | hprt::PRTRST))
                | (1 << hprt::PRTSPD_SHIFT);
        } else if off == regs::dfifo(0) {
            inner.setup.extend_from_slice(&val.to_le_bytes());
            if inner.setup.len() >= 8 {
                let mut pkt = [0u8; 8];
                pkt.copy_from_slice(&inner.setup[..8]);
                inner.setup.clear();
                inner.setups_seen.push(pkt);
                match (pkt[1], pkt[3]) {
                    (6, 1) => {
                        let len = usize::from(u16::from_le_bytes([pkt[6], pkt[7]]));
                        inner.rx_queue = SCRIPT_DESC[..len.min(18)].to_vec();
                    }
                    (6, 2) => inner.rx_queue = SCRIPT_CFG.to_vec(),
                    (5, _) => inner.address = pkt[2],
                    (9, _) => inner.configured = pkt[2],
                    _ => {}
                }
            }
        } else if off == regs::hc(0, regs::HCCHAR) && val & hcchar::CHENA != 0 {
            inner.hcint = hcint::XFERCOMPL | hcint::CHHLTD;
            if val & hcchar::EPDIR_IN != 0 && !inner.rx_queue.is_empty() {
                // One IN packet: status for the queued bytes
                // (chunked by the engine at max-packet; the
                // fixture queues at most one chunk per stage
                // because descriptor reads fit EP0=64, and the
                // 8-byte head fits the assumed EP0=8).
                let n = inner.rx_queue.len();
                inner.rx_status = (n as u32) << 4 | (2 << 17);
            }
        } else if off == regs::hc(0, regs::HCINT) {
            inner.hcint = 0;
        }
    }
}

fn smoke_dwc2_enumerate_root_device() -> TestResult {
    let dev = ScriptDev {
        inner: IrqSafeSpinLock::new(ScriptInner::default()),
    };
    let mut host = HostState {
        channels: ChannelPool::new(8),
    };
    let mut ticks = 0u32;
    let result = enumerate_root_device(&dev, &mut host, 5, 100, &mut || ticks += 1);
    let enumerated = match result {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("enumeration failed against scripted device"),
    };
    if enumerated.address != 5
        || enumerated.speed != PortSpeed::Full
        || enumerated.descriptor.vendor_id != 0x1d6b
        || enumerated.descriptor.max_packet_size0 != 64
        || enumerated.config_total_length != 32
        || enumerated.configuration != 1
        || host.channels.in_use() != 0
    {
        return TestResult::Fail("enumerated device fields wrong");
    }
    let inner = dev.inner.lock();
    // Setup sequence: desc head, desc full, set-address,
    // config header, set-configuration.
    let requests: Vec<u8> = inner.setups_seen.iter().map(|p| p[1]).collect();
    if requests != alloc::vec![6, 6, 5, 6, 9] || inner.address != 5 || inner.configured != 1 {
        return TestResult::Fail("setup sequence wrong");
    }
    drop(inner);
    // No device: powered port with nothing connected refuses
    // as NoDevice inside the budget, channel pool untouched.
    let empty = Model::new();
    let io = Shared(empty.clone());
    let mut host2 = HostState {
        channels: ChannelPool::new(8),
    };
    if enumerate_root_device(&io, &mut host2, 5, 4, &mut || {}) != Err(Dwc2Error::NoDevice)
        || host2.channels.in_use() != 0
    {
        return TestResult::Fail("empty port not NoDevice");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/usb/dwc2", smoke_dwc2_enumerate_root_device);
