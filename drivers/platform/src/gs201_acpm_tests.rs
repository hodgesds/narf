// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: ACPM census against a panther-shaped
//! tree and the seam's refusal order against a mock
//! transport. Nothing here sends to hardware.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Panther-shaped ACPM tree: IPC block, core, two MFD
/// buses, clock/DVFS/TMU channel consumers.
fn panther_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let ipc_reg = be(&[
        0,
        0x1821_0000,
        0x1000,
        0,
        0x1850_0000,
        0x4_8000,
        0,
        0x1802_048c,
        0x14,
    ]);
    let ipc_irq = be(&[0, 0x4e, 4]);
    let ipc_chan = be(&[12]);
    let initdata = be(&[0xa000]);
    let fvmap = be(&[0x31000]);
    let dump_base = be(&[0x1850_5000]);
    let dump_size = be(&[0x43000]);
    let core_reg = be(&[0, 0x1804_0000, 0x1000]);
    let core_chan = be(&[4]);
    let bus0_phandle = be(&[0x2d1]);
    let bus1_phandle = be(&[0x2d2]);
    let clk_chan = be(&[0]);
    let dvfs_chan = be(&[1]);
    let tmu_chan = be(&[9]);
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "acpm_ipc",
                props: &[
                    ("compatible", b"google,gs-acpm-ipc\0"),
                    ("reg", &ipc_reg[..]),
                    ("interrupts", &ipc_irq[..]),
                    ("acpm-ipc-channel", &ipc_chan[..]),
                    ("initdata-base", &initdata[..]),
                    ("fvmap_addr", &fvmap[..]),
                    ("dump-base", &dump_base[..]),
                    ("dump-size", &dump_size[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "acpm",
                props: &[
                    ("compatible", b"google,gs-acpm\0"),
                    ("reg", &core_reg[..]),
                    ("acpm-ipc-channel", &core_chan[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "acpm_mfd_bus@18100000",
                props: &[
                    ("compatible", b"google,i2c-acpm\0"),
                    ("status", b"okay\0"),
                    ("phandle", &bus0_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "acpm_mfd_bus@18110000",
                props: &[
                    ("compatible", b"google,i2c-acpm\0"),
                    ("status", b"okay\0"),
                    ("phandle", &bus1_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "clock-controller@1e080000",
                props: &[
                    ("compatible", b"samsung,gs201-clock\0"),
                    ("acpm-ipc-channel", &clk_chan[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "exynos-dm@17000000",
                props: &[
                    ("compatible", b"samsung,exynos-dvfs-manager\0"),
                    ("acpm-ipc-channel", &dvfs_chan[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "acpm_tmu",
                props: &[("acpm-ipc-channel", &tmu_chan[..])],
                children: &[],
            },
        ],
    )
}

fn smoke_gs201_acpm_census() -> TestResult {
    let census = census_dt(&panther_tree());
    if census.validate().is_err() {
        return TestResult::Fail("panther census validates");
    }
    let Some(ipc) = &census.ipc else {
        return TestResult::Fail("ipc node found");
    };
    if ipc.regs.len() != 3
        || ipc.regs[0] != (0x1821_0000, 0x1000)
        || ipc.regs[2] != (0x1802_048c, 0x14)
        || ipc.channel != Some(12)
        || ipc.interrupt_cells != vec![0, 0x4e, 4]
        || ipc.initdata_base != Some(0xa000)
        || ipc.fvmap_addr != Some(0x31000)
        || ipc.dump != Some((0x1850_5000, 0x43000))
    {
        return TestResult::Fail("ipc fields");
    }
    if census.mfd_buses.len() != 2
        || !census.mfd_buses.iter().all(|bus| bus.enabled)
        || census.mfd_buses[0].phandle != Some(0x2d1)
    {
        return TestResult::Fail("mfd buses");
    }
    for channel in [0u32, 1, 4, 9, 12] {
        if !census.known_channel(channel) {
            return TestResult::Fail("known channels");
        }
    }
    if census.known_channel(7) {
        return TestResult::Fail("unknown channel stays unknown");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_acpm", smoke_gs201_acpm_census);

#[derive(Debug)]
struct Mock {
    calls: IrqSafeSpinLock<Vec<(u32, Vec<u32>)>>,
}

impl Default for Mock {
    fn default() -> Self {
        Self {
            calls: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl AcpmTransport for Arc<Mock> {
    fn transact(&self, channel: u32, message: &AcpmMessage) -> Result<AcpmResponse, AcpmError> {
        self.calls.lock().push((channel, message.words.clone()));
        Ok(AcpmResponse {
            words: vec![0xa5a5],
        })
    }
}

fn smoke_gs201_acpm_refusal_order() -> TestResult {
    let census = census_dt(&panther_tree());
    let message = AcpmMessage {
        words: vec![1, 2],
        response_words: 1,
    };
    // Encoding unproven: transport never consulted, even
    // for a known channel with a working mock installed.
    let mock = Arc::new(Mock::default());
    let seam = AcpmSeam::new(census.clone(), Some(mock.clone()), false);
    if seam.send(1, &message) != Err(AcpmError::EncodingUnproven) || !mock.calls.lock().is_empty() {
        return TestResult::Fail("unproven encoding refuses first");
    }
    // Proven + unknown channel: still refused pre-transport.
    let seam = AcpmSeam::new(census.clone(), Some(mock.clone()), true);
    if seam.send(7, &message) != Err(AcpmError::UnknownChannel) || !mock.calls.lock().is_empty() {
        return TestResult::Fail("unknown channel refuses");
    }
    // Proven + known channel: exactly one mock call.
    match seam.send(1, &message) {
        Ok(response) if response.words == vec![0xa5a5] => {}
        _ => return TestResult::Fail("known channel reaches mock"),
    }
    if mock.calls.lock().as_slice() != [(1, vec![1, 2])] {
        return TestResult::Fail("mock saw the message once");
    }
    // Proven but no transport: the production default.
    let seam = AcpmSeam::<NoTransport>::new(census, None, true);
    if seam.send(1, &message) != Err(AcpmError::NoTransport) {
        return TestResult::Fail("no transport refuses");
    }
    if NoTransport.transact(1, &message) != Err(AcpmError::NoTransport) {
        return TestResult::Fail("NoTransport refuses");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_acpm",
    smoke_gs201_acpm_refusal_order
);

fn smoke_gs201_acpm_census_refusals() -> TestResult {
    // Consumers without an IPC block.
    let mut census = AcpmCensus::default();
    census.channels.push(ChannelUse {
        path: String::from("/acpm_tmu"),
        compatible: None,
        channel: 9,
    });
    if census.validate() != Err(CensusError::NoIpcNode) {
        return TestResult::Fail("consumers need ipc block");
    }
    // Duplicate channel.
    census.ipc = Some(IpcNode::default());
    census.channels.push(ChannelUse {
        path: String::from("/other"),
        compatible: None,
        channel: 9,
    });
    if census.validate() != Err(CensusError::DuplicateChannel { channel: 9 }) {
        return TestResult::Fail("duplicate channel refuses");
    }
    // Empty census is valid and routes nothing.
    let empty = AcpmCensus::default();
    if empty.validate().is_err() || empty.known_channel(0) {
        return TestResult::Fail("empty census valid, routes nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_acpm",
    smoke_gs201_acpm_census_refusals
);

// ---- Mailbox transport fixture ---------------------------
//
// SRAM layout: initdata at 0xa000 (the stock value),
// descriptor table at 0xa100, two channels (1 = polling,
// 9 = interrupt-completion), qlen 4, mlen 32. The mock
// firmware answers on doorbell: it drains every pending TX
// slot into the RX ring, preserving the sequence field.

const FIX_SRAM_LEN: u32 = 0x1_0000;
const FIX_CHANS: u32 = 0xa100;
const FIX_QLEN: u32 = 4;
const FIX_MLEN: u32 = 32;

#[derive(Debug)]
struct MockHardware {
    sram: IrqSafeSpinLock<Vec<u32>>,
    reg_writes: IrqSafeSpinLock<Vec<(u32, u32)>>,
    respond: IrqSafeSpinLock<bool>,
}

impl MockHardware {
    fn new() -> Arc<Self> {
        let hw = Arc::new(Self {
            sram: IrqSafeSpinLock::new(vec![0; (FIX_SRAM_LEN / 4) as usize]),
            reg_writes: IrqSafeSpinLock::new(Vec::new()),
            respond: IrqSafeSpinLock::new(true),
        });
        hw.set(GS101_INITDATA_BASE + SHMEM_CHANS_OFFSET, FIX_CHANS);
        hw.set(GS101_INITDATA_BASE + SHMEM_NUM_CHANS_OFFSET, 2);
        // Channel 1 (polling): TX base 0xb000, RX base
        // 0xb100, index words at 0xb200..
        hw.descriptor(0, 1, 0xb000, 0xb100, 0xb200, 1);
        // Channel 9 (interrupt completion).
        hw.descriptor(1, 9, 0xc000, 0xc100, 0xc200, 0);
        hw
    }

    fn set(&self, offset: u32, value: u32) {
        self.sram.lock()[(offset / 4) as usize] = value;
    }

    fn get(&self, offset: u32) -> u32 {
        self.sram.lock()[(offset / 4) as usize]
    }

    /// Descriptor `index`: AP TX queue at `tx_base` with
    /// rear/front words at `idx`/`idx+4`, AP RX queue at
    /// `rx_base` with rear/front at `idx+8`/`idx+12`.
    fn descriptor(&self, index: u32, id: u32, tx_base: u32, rx_base: u32, idx: u32, poll: u32) {
        let desc = FIX_CHANS + index * CHAN_DESC_SIZE;
        let field = |word: u32, value: u32| self.set(desc + word * 4, value);
        field(0, id);
        field(4, idx); // rx_rear  = AP TX rear
        field(5, idx + 4); // rx_front = AP TX front
        field(6, tx_base);
        field(10, idx + 8); // tx_rear  = AP RX rear
        field(11, idx + 12); // tx_front = AP RX front
        field(12, rx_base);
        field(13, FIX_QLEN);
        field(14, FIX_MLEN);
        field(17, poll);
    }

    /// Firmware step for channel 1: answer every pending
    /// TX slot, in order.
    fn firmware_step(&self) {
        let respond = *self.respond.lock();
        if !respond {
            return;
        }
        let mut sram = self.sram.lock();
        let word = |sram: &Vec<u32>, offset: u32| sram[(offset / 4) as usize];
        let tx_rear = word(&sram, 0xb200);
        let tx_front = word(&sram, 0xb204);
        let mut rx_front = word(&sram, 0xb20c);
        let mut slot = tx_rear;
        while slot != tx_front {
            let tx_base = 0xb000 + slot * FIX_MLEN;
            let rx_base = 0xb100 + rx_front * FIX_MLEN;
            let w0 = word(&sram, tx_base);
            let w1 = word(&sram, tx_base + 4);
            sram[(rx_base / 4) as usize] = w0;
            sram[((rx_base + 4) / 4) as usize] = w1 + 1;
            sram[((rx_base + 8) / 4) as usize] = 0xabcd;
            rx_front = (rx_front + 1) % FIX_QLEN;
            slot = (slot + 1) % FIX_QLEN;
        }
        sram[(0xb200 / 4) as usize] = tx_front;
        sram[(0xb20c / 4) as usize] = rx_front;
    }
}

impl WordIo for Arc<MockHardware> {
    fn read32(&self, offset: u32) -> Result<u32, AcpmError> {
        if offset % 4 != 0 || offset + 4 > FIX_SRAM_LEN {
            return Err(AcpmError::FirmwareDataInvalid);
        }
        Ok(self.get(offset))
    }
    fn write32(&self, offset: u32, value: u32) -> Result<(), AcpmError> {
        if offset % 4 != 0 || offset + 4 > FIX_SRAM_LEN {
            return Err(AcpmError::FirmwareDataInvalid);
        }
        self.set(offset, value);
        Ok(())
    }
}

/// Mailbox register window over the same mock: doorbell
/// writes trigger the firmware step.
#[derive(Debug)]
struct MockRegs(Arc<MockHardware>);

impl WordIo for MockRegs {
    fn read32(&self, _offset: u32) -> Result<u32, AcpmError> {
        Ok(0)
    }
    fn write32(&self, offset: u32, value: u32) -> Result<(), AcpmError> {
        self.0.reg_writes.lock().push((offset, value));
        if offset == MBOX_INTGR1 {
            self.0.firmware_step();
        }
        Ok(())
    }
}

fn fix_transport(
    hw: &Arc<MockHardware>,
    poll_attempts: u32,
) -> Result<MailboxTransport<Arc<MockHardware>, MockRegs>, AcpmError> {
    MailboxTransport::new(
        hw.clone(),
        MockRegs(hw.clone()),
        FIX_SRAM_LEN,
        GS101_INITDATA_BASE,
        poll_attempts,
    )
}

fn smoke_gs201_acpm_mailbox_roundtrip() -> TestResult {
    let hw = MockHardware::new();
    // Descriptor parse: geometry and the TX/RX name swap.
    let channels = match parse_firmware_channels(&hw, FIX_SRAM_LEN, GS101_INITDATA_BASE) {
        Ok(channels) => channels,
        Err(_) => return TestResult::Fail("descriptor parse"),
    };
    if channels.len() != 2
        || channels[0].id != 1
        || !channels[0].poll_completion
        || channels[0].tx.base_offset != 0xb000
        || channels[0].rx.base_offset != 0xb100
        || channels[0].qlen != FIX_QLEN
        || channels[0].mlen != FIX_MLEN
        || channels[1].id != 9
        || channels[1].poll_completion
    {
        return TestResult::Fail("descriptor fields");
    }
    let transport = match fix_transport(&hw, 16) {
        Ok(transport) => transport,
        Err(_) => return TestResult::Fail("transport arms"),
    };
    // Arming masks AP-side interrupts, rings nothing.
    if hw.reg_writes.lock().as_slice() != [(MBOX_INTMR0, MBOX_CHANNEL_MASK)] {
        return TestResult::Fail("mask on arm");
    }
    let message = AcpmMessage {
        words: vec![0x10, 41],
        response_words: 3,
    };
    let response = match transport.transact(1, &message) {
        Ok(response) => response,
        Err(_) => return TestResult::Fail("roundtrip"),
    };
    // Sequence 1 stamped into word 0, reply sized exactly.
    if response.words != vec![(1 << SEQNUM_SHIFT) | 0x10, 42, 0xabcd] {
        return TestResult::Fail("response words");
    }
    // Doorbell rang channel 1 exactly once; TX slot was
    // zero-filled past the message; fronts advanced.
    if hw.reg_writes.lock().as_slice() != [(MBOX_INTMR0, MBOX_CHANNEL_MASK), (MBOX_INTGR1, 1 << 1)]
        || hw.get(0xb000 + 8) != 0
        || hw.get(0xb204) != 1
        || hw.get(0xb208) != 1
    {
        return TestResult::Fail("doorbell and ring state");
    }
    // Second transfer takes sequence 2.
    let response = match transport.transact(1, &message) {
        Ok(response) => response,
        Err(_) => return TestResult::Fail("second roundtrip"),
    };
    if response.words.first() != Some(&((2 << SEQNUM_SHIFT) | 0x10)) {
        return TestResult::Fail("sequence increments");
    }
    // Refusals: unknown channel, interrupt channel, empty
    // and oversized messages — none rings the doorbell.
    let writes_before = hw.reg_writes.lock().len();
    if transport.transact(7, &message) != Err(AcpmError::UnknownChannel)
        || transport.transact(9, &message) != Err(AcpmError::InterruptModeUnsupported)
        || transport.transact(
            1,
            &AcpmMessage {
                words: Vec::new(),
                response_words: 1,
            },
        ) != Err(AcpmError::InvalidMessage)
        || transport.transact(
            1,
            &AcpmMessage {
                words: vec![0; 9],
                response_words: 1,
            },
        ) != Err(AcpmError::MessageTooLarge)
        || hw.reg_writes.lock().len() != writes_before
    {
        return TestResult::Fail("transport refusals");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_acpm",
    smoke_gs201_acpm_mailbox_roundtrip
);

fn smoke_gs201_acpm_mailbox_timeout_and_late_drain() -> TestResult {
    let hw = MockHardware::new();
    *hw.respond.lock() = false;
    let transport = match fix_transport(&hw, 3) {
        Ok(transport) => transport,
        Err(_) => return TestResult::Fail("transport arms"),
    };
    let message = AcpmMessage {
        words: vec![0x20, 1],
        response_words: 2,
    };
    if transport.transact(1, &message) != Err(AcpmError::Timeout) {
        return TestResult::Fail("silent firmware times out");
    }
    // Firmware wakes: the next transfer drains the late
    // sequence-1 reply and returns its own sequence-2
    // reply, never aliasing the two.
    *hw.respond.lock() = true;
    let response = match transport.transact(1, &message) {
        Ok(response) => response,
        Err(_) => return TestResult::Fail("late drain roundtrip"),
    };
    if response.words != vec![(2 << SEQNUM_SHIFT) | 0x20, 2] {
        return TestResult::Fail("late reply not aliased");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_acpm",
    smoke_gs201_acpm_mailbox_timeout_and_late_drain
);

fn smoke_gs201_acpm_mailbox_malformed() -> TestResult {
    // Each mutation refuses the whole table.
    for (offset, value) in [
        (GS101_INITDATA_BASE + SHMEM_NUM_CHANS_OFFSET, 0),
        (GS101_INITDATA_BASE + SHMEM_NUM_CHANS_OFFSET, 17),
        (GS101_INITDATA_BASE + SHMEM_CHANS_OFFSET, FIX_SRAM_LEN - 4),
        (FIX_CHANS + 13 * 4, 0),           // qlen 0
        (FIX_CHANS + 14 * 4, 30),          // mlen unaligned
        (FIX_CHANS + 14 * 4, 0x1_0000),    // mlen over bound
        (FIX_CHANS + 6 * 4, FIX_SRAM_LEN), // TX ring outside SRAM
        (FIX_CHANS + CHAN_DESC_SIZE, 1),   // duplicate id
        (FIX_CHANS, 16),                   // id past doorbell
    ] {
        let hw = MockHardware::new();
        hw.set(offset, value);
        if parse_firmware_channels(&hw, FIX_SRAM_LEN, GS101_INITDATA_BASE)
            != Err(AcpmError::FirmwareDataInvalid)
        {
            return TestResult::Fail("malformed descriptor refuses");
        }
    }
    // Queue full: TX rear already at the next front.
    let hw = MockHardware::new();
    hw.set(0xb200, 1);
    let transport = match fix_transport(&hw, 3) {
        Ok(transport) => transport,
        Err(_) => return TestResult::Fail("transport arms"),
    };
    let message = AcpmMessage {
        words: vec![0x30],
        response_words: 1,
    };
    if transport.transact(1, &message) != Err(AcpmError::QueueFull) {
        return TestResult::Fail("full queue refuses");
    }
    // Corrupt RX slot (sequence 0): refuse, ring untouched,
    // no doorbell.
    let hw = MockHardware::new();
    hw.set(0xb20c, 1); // RX front: one pending slot
    hw.set(0xb100, 0); // its sequence field is 0
    let transport = match fix_transport(&hw, 3) {
        Ok(transport) => transport,
        Err(_) => return TestResult::Fail("transport arms"),
    };
    let writes_before = hw.reg_writes.lock().len();
    if transport.transact(1, &message) != Err(AcpmError::FirmwareDataInvalid)
        || hw.get(0xb208) != 0
        || hw.reg_writes.lock().len() != writes_before
    {
        return TestResult::Fail("corrupt rx refuses untouched");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_acpm",
    smoke_gs201_acpm_mailbox_malformed
);

fn smoke_gs201_acpm_mailbox_plan() -> TestResult {
    // Panther vendor shape: plan describes the windows,
    // claims nothing.
    let census = census_dt(&panther_tree());
    let plan = match census.mailbox_plan() {
        Ok(plan) => plan,
        Err(_) => return TestResult::Fail("panther plan"),
    };
    if plan.mailbox != (0x1821_0000, 0x1000)
        || plan.sram != (0x1850_0000, 0x4_8000)
        || plan.initdata_base != GS101_INITDATA_BASE
    {
        return TestResult::Fail("plan fields");
    }
    // No ACPM in tree: no plan.
    if AcpmCensus::default().mailbox_plan() != Err(AcpmError::InvalidDeviceTree) {
        return TestResult::Fail("empty census has no plan");
    }
    // Upstream GS101 shape: phandles recorded, plan refuses
    // (window resolution is the gated install step).
    let two = be(&[2]);
    let one = be(&[1]);
    let mboxes = be(&[0x51]);
    let shmem = be(&[0x52]);
    let blob = build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "power-management",
            props: &[
                ("compatible", b"google,gs101-acpm-ipc\0"),
                ("mboxes", &mboxes[..]),
                ("shmem", &shmem[..]),
            ],
            children: &[],
        }],
    );
    let census = census_dt(&blob);
    let ipc = match &census.ipc {
        Some(ipc) => ipc,
        None => return TestResult::Fail("gs101 ipc census"),
    };
    if ipc.mbox_phandle != Some(0x51) || ipc.shmem_phandle != Some(0x52) {
        return TestResult::Fail("gs101 phandles");
    }
    if census.mailbox_plan() != Err(AcpmError::InvalidDeviceTree) {
        return TestResult::Fail("gs101 shape has no vendor plan");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_acpm", smoke_gs201_acpm_mailbox_plan);

fn smoke_gs201_acpm_channel_lookup_and_bound_seam() -> TestResult {
    let census = census_dt(&panther_tree());
    // Channels are tree data, looked up by consumer path.
    if census.channel_for_path("/acpm_tmu") != Some(9)
        || census.channel_for_path("/exynos-dm@17000000") != Some(1)
        || census.channel_for_path("/clock-controller@1e080000") != Some(0)
        || census.channel_for_path("/acpm_mfd_bus@18100000").is_some()
        || census.channel_for_path("/nope").is_some()
        || census.channel_for_path("acpm_tmu").is_some()
    {
        return TestResult::Fail("channel lookup by path");
    }
    // The production seam shape: bound census, no
    // transport, encoding unproven — sends refuse before
    // any transport, on known and unknown channels alike.
    let seam = AcpmSeam::<NoTransport>::new(census, None, false);
    let message = AcpmMessage {
        words: vec![0],
        response_words: 1,
    };
    if seam.send(9, &message) != Err(AcpmError::EncodingUnproven)
        || seam.send(7, &message) != Err(AcpmError::EncodingUnproven)
    {
        return TestResult::Fail("production seam refuses encoding first");
    }
    // Nothing probed in this fixture: no bound seam is
    // fabricated. (A prior smoke may have bound one in a
    // full kernel run, so only the refusal shape is
    // asserted when one exists.)
    if let Some(bound) = bound_seam() {
        if bound.send(9, &message) != Err(AcpmError::EncodingUnproven) {
            return TestResult::Fail("bound seam refuses encoding first");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_acpm",
    smoke_gs201_acpm_channel_lookup_and_bound_seam
);
