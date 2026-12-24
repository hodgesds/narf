// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixtures for the BCM2711 RNG200: Pi 4 shaped DT parse (Linux
//! `bcm2711.dtsi` rng node) and the init/read/restart
//! conversation over a FIFO model.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{parse_node, DtError, Mmio32, Rng200};

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Pi 4 shape: `/soc` ranges as in `bcm2711.dtsi`,
/// `rng@7e104000` with `reg = <0x7e104000 0x28>`.
fn pi4_tree() -> Vec<u8> {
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
    let reg = be(&[0x7e10_4000, 0x28]);
    let soc_children = [TreeNode {
        name: "rng@7e104000",
        props: &[
            ("compatible", b"brcm,bcm2711-rng200\0" as &[u8]),
            ("reg", &reg[..]),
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

fn smoke_rng200_parse_pi4() -> TestResult {
    let blob = pi4_tree();
    let dt = match parse_node(&blob, "/soc/rng@7e104000") {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("rng node did not parse"),
    };
    if dt.reg != 0xfe10_4000 || dt.reg_size != 0x28 {
        return TestResult::Fail("rng parse mismatch");
    }
    if parse_node(&blob, "/soc") != Err(DtError::NotOurs) {
        return TestResult::Fail("soc node claimed as rng");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto/rng200", smoke_rng200_parse_pi4);

#[derive(Debug)]
struct ModelState {
    ctrl: u32,
    int_status: u32,
    fifo: VecDeque<u32>,
    writes: Vec<(u64, u32)>,
    /// Fail bits re-arm after a restart clears them, to exercise
    /// the one-reset-per-read bound.
    refail: bool,
}

#[derive(Debug)]
struct Model {
    state: IrqSafeSpinLock<ModelState>,
}

impl Model {
    fn new(words: &[u32]) -> Self {
        Self {
            state: IrqSafeSpinLock::new(ModelState {
                ctrl: 0,
                int_status: 0,
                fifo: words.iter().copied().collect(),
                writes: Vec::new(),
                refail: false,
            }),
        }
    }
}

impl Mmio32 for Model {
    fn read32(&self, offset: u64) -> u32 {
        let mut s = self.state.lock();
        match offset {
            0x00 => s.ctrl,
            0x18 => s.int_status,
            0x20 => s.fifo.pop_front().unwrap_or(0),
            0x24 => s.fifo.len() as u32 & 0xff,
            _ => 0,
        }
    }
    fn write32(&self, offset: u64, value: u32) {
        let mut s = self.state.lock();
        s.writes.push((offset, value));
        match offset {
            0x00 => s.ctrl = value,
            0x18 => {
                // Write-1-to-clear, as the restart sequence assumes.
                s.int_status &= !value;
                if s.refail {
                    s.int_status |= 1 << 5;
                }
            }
            _ => {}
        }
    }
}

fn smoke_rng200_read() -> TestResult {
    let dev = Rng200::new(Model::new(&[0x1122_3344, 0x5566_7788, 0x99aa_bbcc]));
    dev.init();
    if dev.io.state.lock().ctrl & 0x1fff != 1 {
        return TestResult::Fail("init did not enable RBGEN");
    }
    // Full words + trailing partial word (consumes a whole word).
    let mut out = [0u8; 10];
    if dev.read(&mut out, 0) != 10
        || out != [0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0xcc, 0xbb]
    {
        return TestResult::Fail("fifo drain mismatch");
    }
    // Empty FIFO, no spin budget: zero bytes, no hang.
    let mut out = [0u8; 4];
    if dev.read(&mut out, 0) != 0 {
        return TestResult::Fail("empty fifo produced bytes");
    }
    dev.cleanup();
    if dev.io.state.lock().ctrl & 0x1fff != 0 {
        return TestResult::Fail("cleanup did not disable RBGEN");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto/rng200", smoke_rng200_read);

fn smoke_rng200_restart_on_fail() -> TestResult {
    let dev = Rng200::new(Model::new(&[0xdead_beef]));
    dev.init();
    dev.io.state.lock().int_status = 1 << 5; // NIST fail
    dev.io.state.lock().writes.clear();
    let mut out = [0u8; 4];
    if dev.read(&mut out, 0) != 4 || out != [0xef, 0xbe, 0xad, 0xde] {
        return TestResult::Fail("read after restart mismatch");
    }
    // Restart sequence: disable, clear status, pulse resets,
    // re-enable (Linux iproc_rng200_restart).
    let writes = dev.io.state.lock().writes.clone();
    let want: Vec<(u64, u32)> = alloc::vec![
        (0x00, 0),
        (0x18, 0xffff_ffff),
        (0x08, 1),
        (0x04, 1),
        (0x04, 0),
        (0x08, 0),
        (0x00, 1),
    ];
    if writes != want {
        return TestResult::Fail("restart sequence mismatch");
    }
    // A fail that re-arms after the restart: one reset per read,
    // then return what was read (zero) instead of looping.
    let dev = Rng200::new(Model::new(&[1, 2, 3]));
    dev.init();
    {
        let mut s = dev.io.state.lock();
        s.int_status = 1 << 31; // master fail lockout
        s.refail = true;
    }
    let mut out = [0u8; 4];
    if dev.read(&mut out, 0) != 0 {
        return TestResult::Fail("persistent fail produced bytes");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto/rng200", smoke_rng200_restart_on_fail);

fn smoke_rng200_hwrng_source() -> TestResult {
    use narf_crypto::hwrng::HwRng;
    // The core's init/cleanup hooks drive RBGEN.
    let dev = Rng200::new(Model::new(&[0x0403_0201, 0x0807_0605]));
    if HwRng::init(&dev).is_err() || dev.io.state.lock().ctrl & 0x1fff != 1 {
        return TestResult::Fail("hwrng init did not enable RBGEN");
    }
    // A non-waiting read returns what the FIFO holds now.
    let mut out = [0u8; 12];
    if HwRng::read(&dev, &mut out, false) != Ok(8) || out[..8] != [1, 2, 3, 4, 5, 6, 7, 8] {
        return TestResult::Fail("non-waiting read did not drain the fifo");
    }
    if HwRng::read(&dev, &mut out, false) != Ok(0) {
        return TestResult::Fail("empty fifo produced bytes");
    }
    // A waiting read on a block whose fail re-arms after the restart
    // returns at once with nothing instead of waiting or looping.
    {
        let mut s = dev.io.state.lock();
        s.fifo.extend([9, 10]);
        s.int_status = 1 << 31;
        s.refail = true;
    }
    if HwRng::read(&dev, &mut out, true) != Ok(0) {
        return TestResult::Fail("failed block produced bytes");
    }
    HwRng::cleanup(&dev);
    if dev.io.state.lock().ctrl & 0x1fff != 0 {
        return TestResult::Fail("hwrng cleanup did not disable RBGEN");
    }
    if super::HWRNG_NAME != "iproc-rng200" {
        return TestResult::Fail("hwrng name differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto/rng200", smoke_rng200_hwrng_source);
