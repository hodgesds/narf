// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GENET v5 fixtures: a Pi 4 shaped tree with the Linux
//! `bcm2711.dtsi` / `bcm2711-rpi-4-b.dts` node values, the pure
//! descriptor/MDIO/MAC encoders, and the MDIO transaction over a
//! recording transport.

extern crate alloc;
use super::*;
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};

const PHY_PHANDLE: u32 = 0x42;

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: root 2/1 cells; `/scb` 2/1 with the
/// `bcm2711.dtsi` ranges window holding GENET
/// (`ethernet@7d580000`, reg `<0 0x7d580000 0x10000>`, interrupts
/// `<GIC_SPI 157 IRQ_TYPE_LEVEL_HIGH>, <GIC_SPI 158
/// IRQ_TYPE_LEVEL_HIGH>` = `<0 157 4 0 158 4>`, `phy-mode =
/// "rgmii-rxid"`, `brcm,genet-mdio-v5` child with the PHY at
/// MDIO address 1).
fn pi4_tree(status: &'static [u8]) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let zero = be(&[0]);
    let scb_ranges = be(&[0, 0x7c00_0000, 0, 0xfc00_0000, 0x0380_0000]);
    let genet_reg = be(&[0, 0x7d58_0000, 0x1_0000]);
    let genet_irq = be(&[0, 157, 4, 0, 158, 4]);
    let phy_handle = be(&[PHY_PHANDLE]);
    let phy_reg = be(&[1]);
    let mdio_reg = be(&[0xe14, 0x8]);
    let mac: &[u8] = &[0xdc, 0xa6, 0x32, 0x01, 0x02, 0x03];
    let phy_children = [TreeNode {
        name: "ethernet-phy@1",
        props: &[("reg", &phy_reg[..]), ("phandle", &phy_handle[..])],
        children: &[],
    }];
    let genet_children = [TreeNode {
        name: "mdio@e14",
        props: &[
            ("compatible", b"brcm,genet-mdio-v5\0"),
            ("reg", &mdio_reg[..]),
            ("#address-cells", &one[..]),
            ("#size-cells", &zero[..]),
        ],
        children: &phy_children,
    }];
    let scb_children = [TreeNode {
        name: "ethernet@7d580000",
        props: &[
            ("compatible", b"brcm,bcm2711-genet-v5\0"),
            ("reg", &genet_reg[..]),
            ("interrupts", &genet_irq[..]),
            ("phy-mode", b"rgmii-rxid\0"),
            ("phy-handle", &phy_handle[..]),
            ("local-mac-address", mac),
            ("status", status),
        ],
        children: &genet_children,
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[TreeNode {
            name: "scb",
            props: &[
                ("#address-cells", &two[..]),
                ("#size-cells", &one[..]),
                ("ranges", &scb_ranges[..]),
            ],
            children: &scb_children,
        }],
    )
}

fn smoke_genet_dt_parse_pi4() -> TestResult {
    let tree = pi4_tree(b"okay\0");
    // Leak: parse_node takes the blob by reference; the fixture
    // tree must outlive the call only.
    let node = match parse_node(&tree, "/scb/ethernet@7d580000") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("genet DT node did not parse"),
    };
    if node.reg != 0xfd58_0000 || node.reg_size != 0x1_0000 {
        return TestResult::Fail("genet reg not ranges-translated to 0xfd580000");
    }
    if node.interrupts != [0, 157, 4, 0, 158, 4] || node.interrupt_cells != 6 {
        return TestResult::Fail("genet interrupts not round-tripped");
    }
    if node.phy_mode != PhyMode::RgmiiRxid || node.phy_addr != 1 {
        return TestResult::Fail("genet phy-mode/phy-handle not resolved");
    }
    if node.mac != Some([0xdc, 0xa6, 0x32, 0x01, 0x02, 0x03]) {
        return TestResult::Fail("genet local-mac-address not parsed");
    }
    let disabled = pi4_tree(b"disabled\0");
    if parse_node(&disabled, "/scb/ethernet@7d580000") != Err(DtError::NotOurs) {
        return TestResult::Fail("disabled genet node must decline");
    }
    if parse_node(&tree, "/scb/ethernet@0") != Err(DtError::NotOurs) {
        return TestResult::Fail("absent genet node must decline");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/genet", smoke_genet_dt_parse_pi4);

fn smoke_genet_descriptor_encoders() -> TestResult {
    // TX: status-block-plus-frame length in the high half, qtag
    // 0x3f<<7, CRC+SOP+EOP; DO_CSUM only when requested. A frame
    // that leaves no room for its status block is refused.
    let want = ((60 + STATUS_64_LEN) as u32) << 16 | (0x3f << 7) | 0x0040 | 0x2000 | 0x4000;
    if tx_desc_status(60, false) != Some(want)
        || tx_desc_status(60, true) != Some(want | DMA_TX_DO_CSUM)
        || tx_desc_status(0, false).is_some()
        || tx_desc_status(BUF_LENGTH - STATUS_64_LEN + 1, false).is_some()
        || tx_desc_status(BUF_LENGTH - STATUS_64_LEN, false).is_none()
    {
        return TestResult::Fail("tx descriptor status encoding wrong");
    }
    if rx_desc_status() != ((BUF_LENGTH as u32) << 16) | DMA_OWN {
        return TestResult::Fail("rx descriptor arm encoding wrong");
    }
    // RX: descriptor length covers the 64-byte status block, the
    // 2-byte alignment prefix and the frame.
    let ok = ((STATUS_64_LEN as u32 + 2 + 62) << 16) | DMA_SOP | DMA_EOP;
    if rx_frame_len(ok) != Some(62) {
        return TestResult::Fail("rx frame length decode wrong");
    }
    for bad in [
        ok | 0x0002,                                         // CRC error
        ok | 0x0001,                                         // overflow
        ((STATUS_64_LEN as u32 + 2 + 62) << 16) | DMA_SOP,   // no EOP: fragmented
        (RX_BUF_OFFSET as u32) << 16 | DMA_SOP | DMA_EOP,    // prefix only: runt
        ((BUF_LENGTH as u32 + 2) << 16) | DMA_SOP | DMA_EOP, // overlong
    ] {
        if rx_frame_len(bad).is_some() {
            return TestResult::Fail("bad rx descriptor accepted");
        }
    }
    // Ring free space: empty ring keeps one descriptor spare;
    // wrap-around indices compare as 16-bit counters.
    if tx_free(0, 0) != TOTAL_DESCS - 1
        || tx_free(10, 10) != TOTAL_DESCS - 1
        || tx_free(11, 10) != TOTAL_DESCS - 2
        || tx_free(5, 0xfff0) != TOTAL_DESCS - 1 - 21
        || tx_free(TOTAL_DESCS as u32 - 1, 0) != 0
    {
        return TestResult::Fail("tx ring free-space math wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/genet", smoke_genet_descriptor_encoders);

fn smoke_genet_mac_mdio_rev_encoders() -> TestResult {
    let mac = [0xdc, 0xa6, 0x32, 0x01, 0x02, 0x03];
    let (mac0, mac1) = mac_regs(mac);
    if mac0 != 0xdca6_3201 || mac1 != 0x0203 || mac_from_regs(mac0, mac1) != mac {
        return TestResult::Fail("UMAC MAC packing wrong");
    }
    if !mac_valid(mac) || mac_valid([0; 6]) || mac_valid([0x01, 0, 0, 0, 0, 1]) {
        return TestResult::Fail("MAC validity check wrong");
    }
    // MDIO: PHY 1, BMSR (reg 1) read; BMCR write of 0x1200.
    if mdio_read_cmd(1, 1) != MDIO_RD | (1 << 21) | (1 << 16) {
        return TestResult::Fail("MDIO read command encoding wrong");
    }
    if mdio_write_cmd(1, 0, 0x1200) != MDIO_WR | (1 << 21) | 0x1200 {
        return TestResult::Fail("MDIO write command encoding wrong");
    }
    if umac_speed(10) != Some(0)
        || umac_speed(100) != Some(1)
        || umac_speed(1000) != Some(2)
        || umac_speed(2500).is_some()
    {
        return TestResult::Fail("UMAC speed encoding wrong");
    }
    // v5 silicon reports major 6 in SYS_REV_CTRL[27:24].
    if !rev_is_v5(6 << 24) || rev_is_v5(5 << 24) || rev_is_v5(0) {
        return TestResult::Fail("GENET revision check wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/genet", smoke_genet_mac_mdio_rev_encoders);

/// Recording register transport: stores the last MDIO command,
/// reports the transaction complete (START_BUSY clear) with a
/// preset read value in the low half.
struct FakeIo {
    cmd: IrqSafeSpinLock<u32>,
    read_value: u16,
    fail: bool,
}

impl core::fmt::Debug for FakeIo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeIo").finish_non_exhaustive()
    }
}

impl GenetIo for FakeIo {
    fn read32(&self, offset: u64) -> u32 {
        if offset != MDIO_CMD {
            return 0;
        }
        let cmd = *self.cmd.lock();
        let mut value = (cmd & !MDIO_START_BUSY & !0xffff) | u32::from(self.read_value);
        if self.fail {
            value |= MDIO_READ_FAIL;
        }
        value
    }
    fn write32(&self, offset: u64, value: u32) {
        if offset == MDIO_CMD {
            *self.cmd.lock() = value;
        }
    }
}

fn smoke_genet_mdio_transaction() -> TestResult {
    let mdio = Mdio::new(
        FakeIo {
            cmd: IrqSafeSpinLock::new(0),
            read_value: 0x796d,
            fail: false,
        },
        1,
    );
    match mdio.read_reg(1) {
        Ok(0x796d) => {}
        _ => return TestResult::Fail("MDIO read did not return the PHY value"),
    }
    if *mdio.io.cmd.lock() != mdio_read_cmd(1, 1) | MDIO_START_BUSY {
        return TestResult::Fail("MDIO read command not started as U-Boot does");
    }
    if mdio.write_reg(0, 0x1200).is_err()
        || *mdio.io.cmd.lock() != mdio_write_cmd(1, 0, 0x1200) | MDIO_START_BUSY
    {
        return TestResult::Fail("MDIO write command wrong");
    }
    let failing = Mdio::new(
        FakeIo {
            cmd: IrqSafeSpinLock::new(0),
            read_value: 0xffff,
            fail: true,
        },
        1,
    );
    if failing.read_reg(1) != Err(GenetError::MdioReadFail) {
        return TestResult::Fail("MDIO_READ_FAIL not surfaced");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/genet", smoke_genet_mdio_transaction);

/// Recording INTRL2 transport: preset status/mask-status per
/// instance, every write logged in order.
struct IntrIo {
    stat: [u32; 2],
    mask_status: [u32; 2],
    writes: IrqSafeSpinLock<Vec<(u64, u32)>>,
}

impl core::fmt::Debug for IntrIo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IntrIo").finish_non_exhaustive()
    }
}

impl IntrIo {
    fn new(stat: [u32; 2], mask_status: [u32; 2]) -> Self {
        Self {
            stat,
            mask_status,
            writes: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl GenetIo for IntrIo {
    fn read32(&self, offset: u64) -> u32 {
        let instance = usize::from(offset >= GENET_INTRL2_1_OFF);
        match offset - [GENET_INTRL2_0_OFF, GENET_INTRL2_1_OFF][instance] {
            INTRL2_CPU_STAT => self.stat[instance],
            INTRL2_CPU_MASK_STATUS => self.mask_status[instance],
            _ => 0,
        }
    }
    fn write32(&self, offset: u64, value: u32) {
        self.writes.lock().push((offset, value));
    }
}

fn smoke_genet_intrl2_mask_and_isr() -> TestResult {
    // Register map pinned to Linux bcmgenet.h: INTRL2_0 at
    // 0x200, INTRL2_1 at 0x240, DMA-done bits 13 (RX) and 16
    // (TX), and only those two sources are ever armed.
    if GENET_INTRL2_0_OFF != 0x200
        || GENET_INTRL2_1_OFF != 0x240
        || UMAC_IRQ_RXDMA_DONE != 1 << 13
        || UMAC_IRQ_TXDMA_DONE != 1 << 16
        || INTRL2_0_ENABLE != (1 << 13) | (1 << 16)
    {
        return TestResult::Fail("INTRL2 register/bit map wrong");
    }
    // A bit latched while masked never schedules work.
    if intrl2_status(UMAC_IRQ_RXDMA_DONE, UMAC_IRQ_RXDMA_DONE) != 0
        || intrl2_status(INTRL2_0_ENABLE, UMAC_IRQ_TXDMA_DONE) != UMAC_IRQ_RXDMA_DONE
    {
        return TestResult::Fail("INTRL2 status must mask out masked bits");
    }

    // Bring-up quiesce: both instances masked all, cleared all,
    // mask-clear written 0, in Linux bcmgenet_intr_disable order.
    let io = IntrIo::new([0, 0], [0, 0]);
    intrl2_disable_all(&io);
    let want: Vec<(u64, u32)> = [GENET_INTRL2_0_OFF, GENET_INTRL2_1_OFF]
        .into_iter()
        .flat_map(|base| {
            [
                (base + INTRL2_CPU_MASK_SET, 0xffff_ffff),
                (base + INTRL2_CPU_CLEAR, 0xffff_ffff),
                (base + INTRL2_CPU_MASK_CLEAR, 0),
            ]
        })
        .collect();
    if *io.writes.lock() != want {
        return TestResult::Fail("INTRL2 disable-all sequence wrong");
    }

    // Arming drops the stale latch before unmasking exactly the
    // DMA-done bits, and touches no INTRL2_1 register.
    let io = IntrIo::new([0, 0], [0xffff_ffff, 0xffff_ffff]);
    intrl2_0_enable(&io);
    if *io.writes.lock()
        != alloc::vec![
            (GENET_INTRL2_0_OFF + INTRL2_CPU_CLEAR, INTRL2_0_ENABLE),
            (GENET_INTRL2_0_OFF + INTRL2_CPU_MASK_CLEAR, INTRL2_0_ENABLE),
        ]
    {
        return TestResult::Fail("INTRL2_0 enable sequence wrong");
    }

    // ISR with both DMA-done bits latched and unmasked: masks
    // the scheduled sources first (level line quiesced), then
    // clears the latch, and reports the serviced status.
    let io = IntrIo::new([INTRL2_0_ENABLE, 0], [!INTRL2_0_ENABLE, 0xffff_ffff]);
    if intrl2_handle(&io, GENET_INTRL2_0_OFF, INTRL2_0_ENABLE) != INTRL2_0_ENABLE {
        return TestResult::Fail("INTRL2_0 ISR did not report DMA-done status");
    }
    if *io.writes.lock()
        != alloc::vec![
            (GENET_INTRL2_0_OFF + INTRL2_CPU_MASK_SET, INTRL2_0_ENABLE),
            (GENET_INTRL2_0_OFF + INTRL2_CPU_CLEAR, INTRL2_0_ENABLE),
        ]
    {
        return TestResult::Fail("INTRL2_0 ISR must mask then clear");
    }

    // Spurious delivery (nothing unmasked latched): no writes,
    // reported as not ours. INTRL2_1 with a latched priority
    // event: cleared, never masked/unmasked (no source armed).
    let io = IntrIo::new([UMAC_IRQ_RXDMA_DONE, 1 << 16], [0xffff_ffff, 0]);
    if intrl2_handle(&io, GENET_INTRL2_0_OFF, INTRL2_0_ENABLE) != 0 || !io.writes.lock().is_empty()
    {
        return TestResult::Fail("masked INTRL2_0 latch must be spurious");
    }
    if intrl2_handle(&io, GENET_INTRL2_1_OFF, 0) != 1 << 16
        || *io.writes.lock() != alloc::vec![(GENET_INTRL2_1_OFF + INTRL2_CPU_CLEAR, 1 << 16)]
    {
        return TestResult::Fail("INTRL2_1 event must clear without scheduling");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/genet", smoke_genet_intrl2_mask_and_isr);

fn smoke_genet_tx_csum_info() -> TestResult {
    // IPv4/TCP, IHL 5: L4 at 14+20=34, checksum field at 34+16=50.
    let mut frame = [0u8; 60];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[14 + 9] = 6;
    let want = STATUS_TX_CSUM_LV | (34 << STATUS_TX_CSUM_START_SHIFT) | 50;
    if tx_csum_info(&frame, CsumKind::Tcp) != Some(want) {
        return TestResult::Fail("IPv4/TCP tx_csum_info encoding wrong");
    }
    // IPv4/UDP: field at 34+6=40, UDP protocol flag set.
    frame[14 + 9] = 17;
    let want = STATUS_TX_CSUM_LV | STATUS_TX_CSUM_PROTO_UDP | (34 << 16) | 40;
    if tx_csum_info(&frame, CsumKind::Udp) != Some(want) {
        return TestResult::Fail("IPv4/UDP tx_csum_info encoding wrong");
    }
    // Protocol/kind mismatch never offloads (SCTP is refused at
    // the call site, which maps only Tcp/Udp into `CsumKind`).
    if tx_csum_info(&frame, CsumKind::Tcp).is_some() {
        return TestResult::Fail("mismatched checksum kind accepted");
    }
    // A fragment (MF set) is refused even with the right proto.
    frame[14 + 9] = 6;
    frame[14 + 6] = 0x20;
    if tx_csum_info(&frame, CsumKind::Tcp).is_some() {
        return TestResult::Fail("fragmented IPv4 checksum offload accepted");
    }
    frame[14 + 6] = 0;
    // One VLAN tag shifts the L4 start by 4.
    let mut tagged = [0u8; 64];
    tagged[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    tagged[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    tagged[18] = 0x45;
    tagged[18 + 9] = 6;
    let want = STATUS_TX_CSUM_LV | (38 << 16) | 54;
    if tx_csum_info(&tagged, CsumKind::Tcp) != Some(want) {
        return TestResult::Fail("VLAN-tagged tx_csum_info encoding wrong");
    }
    // IPv6/TCP: L4 at 14+40=54, field at 70.
    let mut frame6 = [0u8; 80];
    frame6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    frame6[14 + 6] = 6;
    let want = STATUS_TX_CSUM_LV | (54 << 16) | 70;
    if tx_csum_info(&frame6, CsumKind::Tcp) != Some(want) {
        return TestResult::Fail("IPv6/TCP tx_csum_info encoding wrong");
    }
    // Truncated (checksum field past the frame) and non-IP refuse.
    if tx_csum_info(&frame6[..60], CsumKind::Tcp).is_some()
        || tx_csum_info(&[0u8; 60], CsumKind::Tcp).is_some()
    {
        return TestResult::Fail("truncated/non-IP checksum offload accepted");
    }
    // Register map pinned to Linux: TBUF block at 0x600, both
    // status-block enables are bit 0, DO_CSUM is 0x0010, and
    // tx_csum_info sits at status-block offset 48.
    if GENET_TBUF_OFF != 0x600
        || TBUF_64B_EN != 1
        || RBUF_64B_EN != 1
        || DMA_TX_DO_CSUM != 0x0010
        || TX_CSUM_INFO_OFF != 48
        || RX_BUF_OFFSET != 66
    {
        return TestResult::Fail("GENET checksum register/bit map wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/genet", smoke_genet_tx_csum_info);

fn no_wait(_: u64) {}

/// A `Genet` over plain memory in place of its registers.
fn memory_genet() -> Option<(Genet, DmaBuffer)> {
    let mut mem = narf_io::alloc_coherent(0x1_0000, DomainId::DRIVER_0).ok()?;
    let region = MmioRegion {
        phys: mem.phys_addr(),
        virt: mem.as_mut_ptr() as u64,
        len: mem.len() as u64,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let io = MmioIo { region };
    let ring = || narf_io::alloc_coherent(TOTAL_DESCS * BUF_LENGTH, DomainId::DRIVER_0).ok();
    let dev = Genet {
        io,
        mdio: Mdio::new(io, 1),
        internal_phy: false,
        clk: None,
        dark: AtomicBool::new(false),
        mac: [0xdc, 0xa6, 0x32, 0x01, 0x02, 0x03],
        rx_bufs: ring()?,
        tx_bufs: ring()?,
        state: IrqSafeSpinLock::new(RingState {
            tx_prod: 0,
            rx_cons: 0,
        }),
        asleep: AtomicBool::new(false),
        phy_busy: AtomicBool::new(false),
        observed: IrqSafeSpinLock::new(PhyLink::up(Some(1000), None)),
        ifname: IfName::new(),
    };
    Some((dev, mem))
}

/// What a power-on leaves: no register but the revision, and DMA is off.
fn power_on(io: &MmioIo) {
    for offset in (0..io.region.len).step_by(4) {
        io.write32(offset, 0);
    }
    io.write32(SYS_REV_CTRL, 6 << 24);
    for base in [TDMA_REG_BASE, RDMA_REG_BASE] {
        io.write32(base + engine::DMA_STATUS, engine::DMA_DISABLED);
    }
}

/// `bcmgenet_suspend` and `bcmgenet_resume`, with registers that are gone after
/// the sleep.
fn smoke_genet_sleep_and_resume() -> TestResult {
    let Some((dev, _mem)) = memory_genet() else {
        return TestResult::Skip("no memory for the rings");
    };
    let io = dev.io;
    power_on(&io);
    let meta = narf_net::TxMeta::default();
    let rings = engine::start_rings(&io, |i| dev.buf_addr(&dev.rx_bufs, i));
    *dev.state.lock() = rings;
    engine::enable_mac(&io);
    if dev.tx(&[1; 60], meta).is_err() || io.read32(TDMA_PROD_INDEX) != 1 {
        return TestResult::Fail("the model does not transmit");
    }

    // The link observer has the PHY: the sleep waits and then gives up.
    let busy = dev.claim_phy();
    if dev.sleep() != Err(DevicePmError::Busy) || dev.tx(&[1; 60], meta).is_err() {
        return TestResult::Fail("a refused sleep did not leave a running port");
    }
    drop(busy);

    if dev.sleep().is_err() {
        return TestResult::Fail("genet did not go to sleep");
    }
    let rx_ring_on = (1 << (DEFAULT_Q as u32 + DMA_RING_BUF_EN_SHIFT)) | DMA_EN;
    if io.read32(UMAC_CMD) & (CMD_TX_EN | CMD_RX_EN) != 0
        || io.read32(TDMA_REG_BASE + DMA_CTRL) & rx_ring_on != 0
        || io.read32(RDMA_REG_BASE + DMA_CTRL) & rx_ring_on != 0
    {
        return TestResult::Fail("the MAC or its DMA runs in the sleep");
    }
    if io.read32(GENET_INTRL2_0_OFF + INTRL2_CPU_MASK_SET) != !0
        || io.read32(GENET_INTRL2_0_OFF + INTRL2_CPU_MASK_CLEAR) != 0
    {
        return TestResult::Fail("an interrupt source is open in the sleep");
    }
    // `BMCR_PDOWN`.
    if io.read32(MDIO_CMD) != mdio_write_cmd(1, 0, 0x0800) | MDIO_START_BUSY {
        return TestResult::Fail("the PHY was not told to power down");
    }
    // Nobody touches the registers meanwhile, whatever they say.
    power_on(&io);
    io.write32(RDMA_PROD_INDEX, 1);
    dev.napi_complete();
    dev.observe_link();
    if dev.tx(&[2; 60], meta) != Err(GenetError::LinkDown)
        || dev.rx_desc(&mut [0; 64]).is_some()
        || dev.rx_pending()
        || io.read32(GENET_INTRL2_0_OFF + INTRL2_CPU_MASK_CLEAR) != 0
        || io.read32(MDIO_CMD) != 0
        || io.read32(TDMA_PROD_INDEX) != 0
    {
        return TestResult::Fail("the datapath ran in the sleep");
    }

    // A MAC that does not answer stays off.
    io.write32(SYS_REV_CTRL, !0);
    if dev.wake() != Err(DevicePmError::DriverError) || dev.tx(&[2; 60], meta).is_ok() {
        return TestResult::Fail("a MAC that is gone came back");
    }
    power_on(&io);
    // A second resume finds nothing to do.
    if [dev.wake(), dev.wake()] != [Ok(()); 2] {
        return TestResult::Fail("genet did not resume");
    }
    let last = GENET_RX_OFF + (TOTAL_DESCS as u64 - 1) * DMA_DESC_SIZE;
    if (io.read32(UMAC_MAC0), io.read32(UMAC_MAC1)) != (0xdca6_3201, 0x0203)
        || io.read32(UMAC_CMD) & (CMD_TX_EN | CMD_RX_EN) != CMD_TX_EN | CMD_RX_EN
        || io.read32(RDMA_REG_BASE + DMA_CTRL) & rx_ring_on != rx_ring_on
        || io.read32(TDMA_REG_BASE + DMA_CTRL) & rx_ring_on != rx_ring_on
        || io.read32(last + DMA_DESC_LENGTH_STATUS) != rx_desc_status()
        || io.read32(last + DMA_DESC_ADDRESS_LO)
            != dev.buf_addr(&dev.rx_bufs, TOTAL_DESCS - 1) as u32
    {
        return TestResult::Fail("resume did not program the port again");
    }
    if dev.rx_pending() || dev.tx(&[3; 60], meta).is_err() || io.read32(TDMA_PROD_INDEX) != 1 {
        return TestResult::Fail("the rings do not start empty after a sleep");
    }
    if *dev.observed.lock() != PhyLink::DOWN {
        return TestResult::Fail("the link of before the sleep was kept");
    }
    // An engine that never stops holds the sleep up for a limited time.
    io.write32(TDMA_REG_BASE + engine::DMA_STATUS, 0);
    if engine::stop(&io, no_wait) || io.read32(UMAC_CMD) & (CMD_TX_EN | CMD_RX_EN) != 0 {
        return TestResult::Fail("a DMA engine that runs was taken for a stopped one");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/genet", smoke_genet_sleep_and_resume);

/// The main clock of a model.
#[derive(Debug, Default)]
struct MainClock(AtomicBool);

impl narf_clk::ClockProvider for MainClock {
    fn rate(&self, _: &[u32]) -> Result<u64, ClockError> {
        Err(ClockError::RateUnknown)
    }
    fn enable(&self, _: &[u32]) -> Result<(), ClockError> {
        self.0.store(true, Ordering::Release);
        Ok(())
    }
    fn disable(&self, _: &[u32]) {
        self.0.store(false, Ordering::Release);
    }
}

/// `bcmgenet_suspend_noirq` and `bcmgenet_resume_noirq` for an internal PHY:
/// `GENET_POWER_PASSIVE` and the main clock.
fn smoke_genet_internal_phy_sleeps_without_power() -> TestResult {
    use narf_power::device_pm::DevicePmOps;
    let Some((mut dev, _mem)) = memory_genet() else {
        return TestResult::Skip("no memory for the rings");
    };
    let main = Arc::new(MainClock::default());
    let clk = Clock::from_provider(main.clone(), Vec::new());
    if clk.prepare_enable().is_err() {
        return TestResult::Fail("the clock of the model does not run");
    }
    dev.internal_phy = true;
    dev.clk = Some(clk);
    let io = dev.io;
    let runs = || main.0.load(Ordering::Acquire);
    // EXT_EXT_PWR_MGMT: PHY_EN, RD, SD, RX and TX, IDDQ_GLBL_PWR, DLL and BIAS.
    const POWER: u64 = 0x80;
    const DOWN: u32 = 0x001f_0083;
    power_on(&io);
    // Bits that are not of the power stay: EXT_ENERGY_DET_MASK goes.
    io.write32(POWER, 1 << 9);
    if dev.suspend_noirq().is_err() || !runs() || io.read32(POWER) != 1 << 9 {
        return TestResult::Fail("a port that runs lost its power");
    }

    if DevicePmOps::suspend(&dev).is_err() || !runs() || io.read32(POWER) != 1 << 9 {
        return TestResult::Fail("the power went before the interrupts");
    }
    if dev.suspend_noirq().is_err() || runs() || io.read32(POWER) != DOWN | 1 << 9 {
        return TestResult::Fail("the PHY or the clock runs in the sleep");
    }
    io.write32(POWER, DOWN | 1 << 12 | 1 << 9);
    if dev.wake() != Err(DevicePmError::DriverError) {
        return TestResult::Fail("the MAC was used without its clock");
    }
    if dev.resume_noirq().is_err() || !runs() || io.read32(POWER) != 1 << 9 {
        return TestResult::Fail("the PHY or the clock did not come back");
    }
    if DevicePmOps::resume(&dev).is_err()
        || io.read32(SYS_PORT_CTRL) != PORT_MODE_INT_EPHY
        || io.read32(UMAC_CMD) & (CMD_TX_EN | CMD_RX_EN) != CMD_TX_EN | CMD_RX_EN
    {
        return TestResult::Fail("the port did not resume");
    }

    // The order of `bcmgenet_power_up`: the reset ends 1 ms after the power came.
    let writes = IrqSafeSpinLock::new(Vec::new());
    let log = PowerLog(&writes);
    engine::internal_phy_power(&log, no_wait, true);
    engine::internal_phy_power(&log, no_wait, false);
    if *writes.lock() != [(POWER, 1 << 8), (POWER, 0), (POWER, DOWN)] {
        return TestResult::Fail("the power of the PHY changes in another order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/genet",
    smoke_genet_internal_phy_sleeps_without_power
);

/// Registers that read 0 and write down what they get.
struct PowerLog<'a>(&'a IrqSafeSpinLock<Vec<(u64, u32)>>);

impl GenetIo for PowerLog<'_> {
    fn read32(&self, _: u64) -> u32 {
        0
    }
    fn write32(&self, offset: u64, value: u32) {
        self.0.lock().push((offset, value));
    }
}

/// `devm_clk_get_optional(dev, "enet")`.
fn smoke_genet_main_clock_of_the_node() -> TestResult {
    const CLOCK: u32 = 0x6e67;
    let (one, reg, clock) = (be(&[1]), be(&[0, 0x1000]), be(&[CLOCK]));
    let zero = be(&[0]);
    let node = |name, names| TreeNode {
        name,
        props: names,
        children: &[],
    };
    let named: &[(&str, &[u8])] = &[
        ("reg", &reg[..]),
        ("clocks", &clock[..]),
        ("clock-names", b"enet\0"),
    ];
    let other: &[(&str, &[u8])] = &[
        ("reg", &reg[..]),
        ("clocks", &clock[..]),
        ("clock-names", b"enet-wol\0"),
    ];
    let fixed = be(&[125_000_000]);
    let provider: &[(&str, &[u8])] = &[
        ("compatible", b"fixed-clock\0"),
        ("#clock-cells", &zero[..]),
        ("clock-frequency", &fixed[..]),
        ("phandle", &clock[..]),
    ];
    let tree = build_rooted(
        &[("#address-cells", &one[..]), ("#size-cells", &one[..])],
        &[
            node("clock", provider),
            node("ethernet@0", named),
            node("ethernet@1", other),
            node("ethernet@2", &[]),
        ],
    );
    let main = enet_clock(&tree, "/ethernet@0");
    let none = ["/ethernet@1", "/ethernet@2"].map(|path| enet_clock(&tree, path));
    narf_clk::unregister_provider(CLOCK);
    if !matches!(main, Ok(Some(clk)) if clk.phandle() == Some(CLOCK)) {
        return TestResult::Fail("the main clock was not found");
    }
    if !matches!(none, [Ok(None), Ok(None)]) {
        return TestResult::Fail("another clock was taken for the main one");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/genet", smoke_genet_main_clock_of_the_node);

/// `genphy_resume` and `genphy_config_aneg`: out of the power-down first, then
/// `BMCR_ANENABLE | BMCR_ANRESTART`.
fn smoke_genet_phy_power() -> TestResult {
    let written = IrqSafeSpinLock::new(Vec::new());
    let write = |bmcr: u16| -> Result<(), ()> {
        written.lock().push(bmcr);
        Ok(())
    };
    let done = engine::phy_power(false, no_wait, write).is_ok()
        && engine::phy_power(true, no_wait, write).is_ok();
    if !done || *written.lock() != [0x0800, 0, 0x1200] {
        return TestResult::Fail("the PHY gets the wrong BMCR values");
    }
    if engine::phy_power(true, no_wait, |_| Err(())).is_ok() {
        return TestResult::Fail("a PHY that does not answer was not reported");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/genet", smoke_genet_phy_power);
