// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: DT discovery against a Pi 4 shaped
//! tree (Linux `bcm2711.dtsi` node values) and the
//! configure/start/stop register sequences against a
//! register model.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// Sparse word store; CS reads report the SYNC toggle
/// flipping after a write, as hardware does after two
/// PCM cycles, so the FIFO-clear wait completes.
#[derive(Debug)]
struct Model {
    inner: IrqSafeSpinLock<ModelInner>,
}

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
    fn reg(&self, off: usize) -> u32 {
        self.inner
            .lock()
            .regs
            .iter()
            .find(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }

    fn writes_to(&self, off: usize) -> Vec<u32> {
        self.inner
            .lock()
            .writes
            .iter()
            .filter(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .collect()
    }
}

impl I2sIo for Model {
    fn read32(&self, off: usize) -> u32 {
        let inner = self.inner.lock();
        inner
            .regs
            .iter()
            .find(|(o, _)| *o == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
    fn write32(&self, off: usize, val: u32) {
        let mut inner = self.inner.lock();
        inner.writes.push((off, val));
        if let Some(slot) = inner.regs.iter_mut().find(|(o, _)| *o == off) {
            slot.1 = val;
        } else {
            inner.regs.push((off, val));
        }
    }
}

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` ranges as in `bcm2711.dtsi`, CPRMAN
/// and DMA providers, `i2s@7e203000` enabled (an overlay
/// does this on a real tree) with PCM clock 31 and TX/RX
/// DMA specifiers 2/3.
fn pi4_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let soc_ranges = be(&[
        0x7e00_0000,
        0,
        0xfe00_0000,
        0x0180_0000,
        0x7c00_0000,
        0,
        0xfc00_0000,
        0x0200_0000,
        0x4000_0000,
        0,
        0xff80_0000,
        0x0080_0000,
    ]);
    let cprman_phandle = be(&[0x11]);
    let dma_phandle = be(&[0x12]);
    let i2s_phandle = be(&[0x13]);
    let i2s_reg = be(&[0x7e20_3000, 0x24]);
    let i2s_irq = be(&[0, 55, 4]);
    let i2s_clk = be(&[0x11, 31]);
    let i2s_dmas = be(&[0x12, 2, 0x12, 3]);
    let soc_children = [
        TreeNode {
            name: "cprman@7e101000",
            props: &[
                ("compatible", b"brcm,bcm2711-cprman\0"),
                ("phandle", &cprman_phandle[..]),
                ("#clock-cells", &one[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "dma@7e007000",
            props: &[
                ("compatible", b"brcm,bcm2835-dma\0"),
                ("phandle", &dma_phandle[..]),
                ("#dma-cells", &one[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "i2s@7e203000",
            props: &[
                ("compatible", b"brcm,bcm2835-i2s\0"),
                ("phandle", &i2s_phandle[..]),
                ("reg", &i2s_reg[..]),
                ("interrupts", &i2s_irq[..]),
                ("clocks", &i2s_clk[..]),
                ("dmas", &i2s_dmas[..]),
                ("dma-names", b"tx\0rx\0"),
            ],
            children: &[],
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
            ],
            children: &soc_children,
        }],
    )
}

fn smoke_bcm_i2s_dt_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let node = match parse_node(&blob, "/soc/i2s@7e203000") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("i2s node did not parse"),
    };
    if node.reg != 0xfe20_3000
        || node.reg_size != 0x24
        || node.phandle != Some(0x13)
        || node.clock != Some((0x11, 31))
        || node.dmas != alloc::vec![(0x12, 2), (0x12, 3)]
        || node.interrupts != alloc::vec![0, 55, 4]
    {
        return TestResult::Fail("i2s parse mismatch");
    }
    if parse_node(&blob, "/soc/dma@7e007000") != Err(DtError::NotOurs) {
        return TestResult::Fail("non-i2s node claimed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_bcm_i2s_dt_parse_pi4);

fn slave_s16() -> Config {
    Config {
        sample_bits: 16,
        rate_hz: 48_000,
        channels: 2,
        format: FrameFormat::I2s,
        bit_clock_master: false,
        frame_sync_master: false,
    }
}

fn smoke_bcm_i2s_program_words() -> TestResult {
    // S16 I2S slave: frame 32, sync 16, positions 1/17,
    // packed mode, CLKM+CLKI+FSM+FSI.
    let prog = match program(&slave_s16()) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("s16 program refused"),
    };
    if prog.mode != 0x03f0_7c10
        || prog.rxc != 0x4018_4118
        || prog.txc != prog.rxc
        || prog.dreq != 0x1030_3020
        || prog.cs_dma_bits != 0x2a0
        || prog.bclk_hz != 48_000 * 32
    {
        return TestResult::Fail("s16 program words mismatch");
    }
    // S32 left-justified master: frame 64, sync 32,
    // positions 0/32, CHWEX + CHWID(8), no packed mode,
    // no CLKM/FSM.
    let s32 = Config {
        sample_bits: 32,
        format: FrameFormat::LeftJustified,
        bit_clock_master: true,
        frame_sync_master: true,
        ..slave_s16()
    };
    let prog = match program(&s32) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("s32 program refused"),
    };
    if prog.mode != (63 << 10 | 32 | MODE_CLKI)
        || prog.rxc != 0xc008_c208
        || prog.bclk_hz != 48_000 * 64
    {
        return TestResult::Fail("s32 program words mismatch");
    }
    // Outside the DAI's stated range: refused, not clamped.
    for bad in [
        Config {
            sample_bits: 8,
            ..slave_s16()
        },
        Config {
            rate_hz: 4_000,
            ..slave_s16()
        },
        Config {
            rate_hz: 768_000,
            ..slave_s16()
        },
        Config {
            channels: 1,
            ..slave_s16()
        },
    ] {
        if program(&bad) != Err(I2sError::InvalidConfig) {
            return TestResult::Fail("invalid config accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_bcm_i2s_program_words);

fn smoke_bcm_i2s_configure_start_stop() -> TestResult {
    let model = Arc::new(Model::default());
    let dev = I2s::new(model.clone(), None);
    // Master without a resolved clock: refused honestly.
    let master = Config {
        bit_clock_master: true,
        ..slave_s16()
    };
    if dev.configure(master) != Err(I2sError::NoClock) {
        return TestResult::Fail("master without clock accepted");
    }
    if dev.start(true) != Err(I2sError::NotConfigured) {
        return TestResult::Fail("start before configure accepted");
    }
    if dev.configure(slave_s16()).is_err() {
        return TestResult::Fail("slave configure failed");
    }
    if model.reg(REG_MODE) != 0x03f0_7c10
        || model.reg(REG_RXC) != 0x4018_4118
        || model.reg(REG_TXC) != 0x4018_4118
        || model.reg(REG_DREQ) != 0x1030_3020
        || model.reg(REG_CS) & 0x2a0 != 0x2a0
    {
        return TestResult::Fail("configure programming mismatch");
    }
    if dev.start(true).is_err() {
        return TestResult::Fail("start failed");
    }
    let cs = model.reg(REG_CS);
    if cs & (CS_EN | CS_STBY | CS_TXON) != (CS_EN | CS_STBY | CS_TXON) || cs & CS_RXON != 0 {
        return TestResult::Fail("start CS mismatch");
    }
    if !model.writes_to(REG_CS).iter().any(|v| v & CS_TXCLR != 0) {
        return TestResult::Fail("FIFO clear missing");
    }
    // Reconfigure while running: busy, registers untouched.
    if dev.configure(slave_s16()) != Err(I2sError::Busy) {
        return TestResult::Fail("reconfigure while running accepted");
    }
    dev.stop(true);
    let cs = model.reg(REG_CS);
    if cs & (CS_TXON | CS_EN) != 0 {
        return TestResult::Fail("stop CS mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers-platform", smoke_bcm_i2s_configure_start_stop);

// The model is shared through Arc so the smoke can read
// registers back after handing it to the device.
impl I2sIo for Arc<Model> {
    fn read32(&self, off: usize) -> u32 {
        (**self).read32(off)
    }
    fn write32(&self, off: usize, val: u32) {
        (**self).write32(off, val)
    }
}
