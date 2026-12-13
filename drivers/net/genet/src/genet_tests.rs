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
    // TX: length in the high half, qtag 0x3f<<7, CRC+SOP+EOP.
    let want = (60u32 << 16) | (0x3f << 7) | 0x0040 | 0x2000 | 0x4000;
    if tx_desc_status(60) != Some(want)
        || tx_desc_status(0).is_some()
        || tx_desc_status(BUF_LENGTH + 1).is_some()
        || tx_desc_status(BUF_LENGTH).is_none()
    {
        return TestResult::Fail("tx descriptor status encoding wrong");
    }
    if rx_desc_status() != ((BUF_LENGTH as u32) << 16) | DMA_OWN {
        return TestResult::Fail("rx descriptor arm encoding wrong");
    }
    // RX: 64-byte descriptor length = 62-byte frame after the
    // 2-byte alignment prefix.
    let ok = (64u32 << 16) | DMA_SOP | DMA_EOP;
    if rx_frame_len(ok) != Some(62) {
        return TestResult::Fail("rx frame length decode wrong");
    }
    for bad in [
        ok | 0x0002,                                         // CRC error
        ok | 0x0001,                                         // overflow
        (64u32 << 16) | DMA_SOP,                             // no EOP: fragmented
        (2u32 << 16) | DMA_SOP | DMA_EOP,                    // prefix only: runt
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
