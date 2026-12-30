// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Lane life fixtures: TC / QoS register images and rate limits, and
//! the device lifecycle (admin up/down, suspend/resume, shutdown,
//! remove).
//!
//! Fixture discipline (as `aqc113/tests.rs`): every expected value is
//! computed by hand from the Linux 7.4-rc5 atlantic sources — the
//! register addresses, masks and shifts of `hw_atl_llh_internal.h` /
//! `hw_atl2_llh_internal.h` and the arithmetic of `hw_atl_b0.c` /
//! `hw_atl2.c` / `hw_atl_a0.c` — and written as literals here, never
//! taken from the driver's constants.

#![cfg(target_arch = "x86_64")]

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::hw::{AqHw, AqHwCaps, AqTcMode, HwOps, RegIo};

// ── A plain register file ──────────────────────────────────────────

/// Registers read back what was written (0 by default); every write is
/// logged.
struct RegFile {
    regs: IrqSafeSpinLock<Vec<(u64, u32)>>,
    log: IrqSafeSpinLock<Vec<(u64, u32)>>,
}

impl RegFile {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            regs: IrqSafeSpinLock::new(Vec::new()),
            log: IrqSafeSpinLock::new(Vec::new()),
        })
    }
    fn get(&self, off: u64) -> u32 {
        self.regs
            .lock()
            .iter()
            .find(|(a, _)| *a == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
    fn written(&self, off: u64) -> bool {
        self.log.lock().iter().any(|(a, _)| *a == off)
    }
}

impl RegIo for RegFile {
    fn read32(&self, off: u64) -> u32 {
        self.get(off)
    }
    fn write32(&self, off: u64, value: u32) {
        self.log.lock().push((off, value));
        let mut regs = self.regs.lock();
        if let Some(slot) = regs.iter_mut().find(|(a, _)| *a == off) {
            slot.1 = value;
        } else {
            regs.push((off, value));
        }
    }
}

fn hw_over(regs: &Arc<RegFile>, caps: &'static AqHwCaps) -> AqHw {
    let r: Arc<dyn RegIo + Send + Sync> = regs.clone();
    AqHw::new(r, caps)
}

/// `(addr, expected)` pairs that must all read back.
fn expect(regs: &RegFile, want: &[(u64, u32)]) -> Result<(), (u64, u32, u32)> {
    for &(a, v) in want {
        let got = regs.get(a);
        if got != v {
            return Err((a, v, got));
        }
    }
    Ok(())
}

macro_rules! check {
    ($regs:expr, $want:expr, $msg:expr) => {
        if expect(&$regs, &$want).is_err() {
            return TestResult::Fail($msg);
        }
    };
}

// Register addresses (hw_atl_llh_internal.h):
//   TPB_TXBBUF_SIZE_ADR(tc)   0x7910 + tc*0x10, msk 0xff
//   TPB_TXBHI/LO_THRESH(tc)   0x7914 + tc*0x10, hi 0x1fff0000 >> 16, lo 0x1fff
//   RPB_RXBBUF_SIZE_ADR(tc)   0x5710 + tc*0x10, msk 0x1ff
//   RPB_RXBHI/LO_THRESH(tc)   0x5714 + tc*0x10, hi 0x3fff0000 >> 16, lo 0x3fff,
//   RPB_RXBXOFF_EN(tc)        same register, bit 31
//   TPS_DESC_RATE_TA_RST/LIM  0x7310 bit 31 / 0x7ff
//   TPS_DESC_VM_ARB_MODE      0x7300 bit 0
//   TPS_DESC_TC_ARB_MODE      0x7200 msk 0x3
//   TPS_DATA_TC_ARB_MODE      0x7100 bit 0 (hw_atl2: msk 0x3)
//   TPS_DESC_TCTCREDIT/WEIGHT 0x7210 + tc*4, 0x0fff0000 >> 16 / 0x1ff
//   TPS_DATA_TCTCREDIT/WEIGHT 0x7110 + tc*4, 0x0fff0000 >> 16 / 0x1ff
//                             (hw_atl2: 0xffff0000 >> 16 / 0x7fff)
//   TPS_TX_DESC_RATE_MODE     0x7900 bit 7
//   TPS_DESC_RATE_EN/X/Y(d)   0x7408 + d*0x10, bit 31 / 0x03ff0000 >> 16 / 0x3fff
//   RPF_RPB_RX_TC_UPT(p)      0x54c4, 3 bits at p*4
// hw_atl2_llh_internal.h:
//   TPB_HIGHEST_PRIO_TC       0x7180 msk 0x7
//   TPB_TX_TC_Q_RAND_MAP_EN   0x7900 bit 9
//   RX_Q_TC_MAP_ADR(q)        0x5900 + (q/8)*4, shift (q*4)%32
//   TX_Q_TC_MAP_ADR(q)        0x799C + (q/4)*4, shift (q*8)%32

const fn txbuf(tc: u64) -> u64 {
    0x7910 + tc * 0x10
}
const fn txthr(tc: u64) -> u64 {
    0x7914 + tc * 0x10
}
const fn rxbuf(tc: u64) -> u64 {
    0x5710 + tc * 0x10
}
const fn rxthr(tc: u64) -> u64 {
    0x5714 + tc * 0x10
}
const fn desc_rate(d: u64) -> u64 {
    0x7408 + d * 0x10
}

// ── hw_atl_b0_hw_qos_set ───────────────────────────────────────────

fn smoke_aqc_life_b0_qos_1_4_8_tcs() -> TestResult {
    use crate::hw_atl::b0::tc::hw_atl_b0_hw_qos_set;
    // 1 TC with PTP, FC full (AQ_CFG_FC_MODE = RX|TX = 3):
    // TX 160-8 = 152 KiB, thresholds 152*32*66/100 = 3210 (0xC8A),
    // 152*32/2 = 2432 (0x980); RX 320-16 = 304, 304*32*66/100 = 6420
    // (0x1914), 304*32/2 = 4864 (0x1300), XOFF on. PTP TC2: TX 8, RX 16,
    // no XOFF. Desc-rate timer 0x7310 = lim 0xA.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    hw.cfg.tcs = 1;
    hw.cfg.is_ptp = true;
    hw.cfg.fc.req = 3;
    hw.cfg.prio_tc_map = [0; 8];
    if hw_atl_b0_hw_qos_set(&mut hw).is_err() {
        return TestResult::Fail("B0 qos_set (1 TC) failed");
    }
    check!(
        regs,
        [
            (0x7310, 0x0000_000A),
            (0x7300, 0),
            (txbuf(0), 152),
            (txthr(0), 0x0C8A_0980),
            (rxbuf(0), 304),
            (rxthr(0), 0x9914_1300),
            (txbuf(2), 8),
            (rxbuf(2), 16),
            (rxthr(2), 0),
            (0x54C4, 0),
        ],
        "B0 1-TC + PTP register image wrong"
    );

    // 4 TCs, no PTP, FC full: TX 40 (thr 844 = 0x34C / 640 = 0x280), RX
    // 80 (thr 1689 = 0x699 / 1280 = 0x500) + XOFF; prio map 4*i/8 =
    // 0,0,1,1,2,2,3,3 → 0x33221100.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    hw.cfg.tcs = 4;
    hw.cfg.is_ptp = false;
    hw.cfg.fc.req = 3;
    hw.cfg.prio_tc_map = [0, 0, 1, 1, 2, 2, 3, 3];
    let _ = hw_atl_b0_hw_qos_set(&mut hw);
    for tc in 0..4 {
        check!(
            regs,
            [
                (txbuf(tc), 40),
                (txthr(tc), 0x034C_0280),
                (rxbuf(tc), 80),
                (rxthr(tc), 0x8699_0500),
            ],
            "B0 4-TC buffer image wrong"
        );
    }
    if regs.written(txbuf(4)) || regs.get(0x54C4) != 0x3322_1100 {
        return TestResult::Fail("B0 4-TC: TC4 touched or prio map != 0x33221100");
    }

    // 8 TCs, no PTP, no FC: TX 20 (thr 422 = 0x1A6 / 320 = 0x140), RX 40
    // (thr 844 = 0x34C / 640 = 0x280), no XOFF; identity prio map.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    hw.cfg.tcs = 8;
    hw.cfg.is_ptp = false;
    hw.cfg.fc.req = 0;
    hw.cfg.prio_tc_map = [0, 1, 2, 3, 4, 5, 6, 7];
    let _ = hw_atl_b0_hw_qos_set(&mut hw);
    for tc in 0..8 {
        check!(
            regs,
            [
                (txbuf(tc), 20),
                (txthr(tc), 0x01A6_0140),
                (rxbuf(tc), 40),
                (rxthr(tc), 0x034C_0280),
            ],
            "B0 8-TC buffer image wrong"
        );
    }
    if regs.get(0x54C4) != 0x7654_3210 {
        return TestResult::Fail("B0 8-TC prio map != 0x76543210");
    }
    // hw_set_fc (op) toggles only TC3's XOFF bit.
    if crate::hw_atl::b0::HW_ATL_OPS_B0
        .hw_set_fc(&mut hw, 2, 3)
        .is_err()
        || regs.get(rxthr(3)) != 0x834C_0280
        || regs.get(rxthr(2)) != 0x034C_0280
    {
        return TestResult::Fail("hw_set_fc(RX, tc 3) wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_b0_qos_1_4_8_tcs);

// ── hw_atl_a0_hw_qos_set ───────────────────────────────────────────

fn smoke_aqc_life_a0_qos() -> TestResult {
    // One TC: data credit 0xFFF / weight 0x64 (0x7110 = 0x0FFF0064), desc
    // credit 0x50 / weight 0x1E (0x7210 = 0x0050001E); TX 160 (thr 3379 =
    // 0xD33 / 2560 = 0xA00), RX 320 (thr 6758 = 0x1A66 / 5120 = 0x1400)
    // + XOFF from FC RX; every priority on TC0.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL_A0_CAPS_AQC107);
    hw.cfg.tcs = 1;
    hw.cfg.fc.req = 2;
    if crate::hw_atl::a0::hw_atl_a0_hw_qos_set(&mut hw).is_err() {
        return TestResult::Fail("A0 qos_set failed");
    }
    check!(
        regs,
        [
            (0x7310, 0x0000_000A),
            (0x7110, 0x0FFF_0064),
            (0x7210, 0x0050_001E),
            (txbuf(0), 160),
            (txthr(0), 0x0D33_0A00),
            (rxbuf(0), 320),
            (rxthr(0), 0x9A66_1400),
            (0x54C4, 0),
        ],
        "A0 qos image wrong"
    );
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_a0_qos);

// ── hw_atl2_hw_qos_set + hw_atl2_hw_queue_to_tc_map_set ────────────

fn smoke_aqc_life_a2_qos_and_queue_map() -> TestResult {
    use crate::hw_atl2::hw::tc::hw_atl2_hw_qos_set;
    // 1 TC + PTP, FC full, 8-TC mode: TX 128-8 = 120 (thr 2534 = 0x9E6 /
    // 1920 = 0x780), RX 172-16 = 156 (thr 3294 = 0xCDE / 2496 = 0x9C0) +
    // XOFF; PTP TC2 TX 8 / RX 16, highest-priority TC 2 (0x7180).
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL2_CAPS_AQC113);
    hw.cfg.tcs = 1;
    hw.cfg.is_ptp = true;
    hw.cfg.fc.req = 3;
    hw.cfg.tc_mode = AqTcMode::Tcs8;
    if hw_atl2_hw_qos_set(&mut hw).is_err() {
        return TestResult::Fail("A2 qos_set (1 TC) failed");
    }
    check!(
        regs,
        [
            (txbuf(0), 120),
            (txthr(0), 0x09E6_0780),
            (rxbuf(0), 156),
            (rxthr(0), 0x8CDE_09C0),
            (txbuf(2), 8),
            (rxbuf(2), 16),
            (0x7180, 2),
            // Random TC→queue map on.
            (0x7900, 1 << 9),
            // 8 TCs x 4 queues: RX nibble per queue, 8 queues a register.
            (0x5900, 0x1111_0000),
            (0x5904, 0x3333_2222),
            (0x5908, 0x5555_4444),
            (0x590C, 0x7777_6666),
            // TX byte per queue, 4 queues (one TC) a register.
            (0x799C, 0),
            (0x79A0, 0x0101_0101),
            (0x79A4, 0x0202_0202),
            (0x79A8, 0x0303_0303),
            (0x79AC, 0x0404_0404),
            (0x79B0, 0x0505_0505),
            (0x79B4, 0x0606_0606),
            (0x79B8, 0x0707_0707),
        ],
        "A2 1-TC + PTP / 8-TC-mode queue map wrong"
    );
    // Every map register is written, even all-zero ones.
    if !regs.written(0x799C) || !regs.written(0x5900) {
        return TestResult::Fail("A2 queue map skipped a register");
    }

    // 4 TCs, no PTP, 4-TC mode: TX 32 (thr 675 = 0x2A3 / 512 = 0x200),
    // RX 43 (thr 908 = 0x38C / 688 = 0x2B0) + XOFF; 4 TCs x 8 queues.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL2_CAPS_AQC113);
    hw.cfg.tcs = 4;
    hw.cfg.is_ptp = false;
    hw.cfg.fc.req = 3;
    hw.cfg.tc_mode = AqTcMode::Tcs4;
    hw.cfg.prio_tc_map = [0, 0, 1, 1, 2, 2, 3, 3];
    let _ = hw_atl2_hw_qos_set(&mut hw);
    for tc in 0..4 {
        check!(
            regs,
            [
                (txbuf(tc), 32),
                (txthr(tc), 0x02A3_0200),
                (rxbuf(tc), 43),
                (rxthr(tc), 0x838C_02B0),
            ],
            "A2 4-TC buffer image wrong"
        );
    }
    check!(
        regs,
        [
            (0x54C4, 0x3322_1100),
            (0x7180, 0),
            (0x5900, 0),
            (0x5904, 0x1111_1111),
            (0x5908, 0x2222_2222),
            (0x590C, 0x3333_3333),
            (0x799C, 0),
            (0x79A0, 0),
            (0x79A4, 0x0101_0101),
            (0x79A8, 0x0101_0101),
            (0x79AC, 0x0202_0202),
            (0x79B0, 0x0202_0202),
            (0x79B4, 0x0303_0303),
            (0x79B8, 0x0303_0303),
        ],
        "A2 4-TC-mode queue map wrong"
    );

    // 8 TCs, no PTP, no FC: TX 16 (thr 337 = 0x151 / 256 = 0x100), RX 21
    // (thr 443 = 0x1BB / 336 = 0x150), no XOFF.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL2_CAPS_AQC113);
    hw.cfg.tcs = 8;
    hw.cfg.is_ptp = false;
    hw.cfg.fc.req = 0;
    hw.cfg.tc_mode = AqTcMode::Tcs8;
    hw.cfg.prio_tc_map = [0, 1, 2, 3, 4, 5, 6, 7];
    let _ = hw_atl2_hw_qos_set(&mut hw);
    for tc in 0..8 {
        check!(
            regs,
            [
                (txbuf(tc), 16),
                (txthr(tc), 0x0151_0100),
                (rxbuf(tc), 21),
                (rxthr(tc), 0x01BB_0150),
            ],
            "A2 8-TC buffer image wrong"
        );
    }
    if regs.get(0x54C4) != 0x7654_3210 {
        return TestResult::Fail("A2 8-TC prio map wrong");
    }

    // An invalid tc_mode: -EINVAL after the random-map enable.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL2_CAPS_AQC113);
    hw.cfg.tc_mode = AqTcMode::Invalid;
    if crate::hw_atl2::hw::tc::hw_atl2_hw_queue_to_tc_map_set(&mut hw)
        != Err(crate::hw::NicError::Invalid)
        || regs.get(0x7900) != 1 << 9
        || regs.written(0x5900)
    {
        return TestResult::Fail("invalid tc_mode not -EINVAL after the rand-map write");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_a2_qos_and_queue_map);

// ── hw_tc_rate_limit_set ───────────────────────────────────────────

fn smoke_aqc_life_b0_tc_rate_limit() -> TestResult {
    // 4 TCs, QoS on, no PTP, 8-TC mode (4 rings per TC: desc = tc*4),
    // 10G link, max rates [1000, 0, 3000, 0] Mbit/s, no min rates.
    // fixed_max_credit = 16352 / 64 = 255; desc TC reg 0x00FF001E; data
    // weight 0x64 / credit 0xFFF (0x0FFF0064). Rate X.Y = 10000 * 2^14 /
    // max: 1000 → 163840 = 10.0 (0x800A0000); 3000 → 54613 = 3 + 5461/2^14
    // (0x80031555); unlimited X = 1 (0x00010000).
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    hw.cfg.tcs = 4;
    hw.cfg.is_qos = true;
    hw.cfg.is_ptp = false;
    hw.cfg.tc_mode = AqTcMode::Tcs8;
    hw.cfg.tc_max_rate = [1000, 0, 3000, 0, 0, 0, 0, 0];
    hw.aq_link_status.mbps = 10000;
    if crate::hw_atl::b0::HW_ATL_OPS_B0
        .hw_tc_rate_limit_set(&mut hw)
        .is_err()
    {
        return TestResult::Fail("B0 rate limit failed");
    }
    check!(
        regs,
        [
            (0x7100, 0),
            (0x7200, 0),
            (0x7900, 0x80),
            (0x7210, 0x00FF_001E),
            (0x7214, 0x00FF_001E),
            (0x7218, 0x00FF_001E),
            (0x721C, 0x00FF_001E),
            (0x7110, 0x0FFF_0064),
            (0x7114, 0x0FFF_0064),
            (0x7118, 0x0FFF_0064),
            (0x711C, 0x0FFF_0064),
            (desc_rate(0), 0x800A_0000),
            (desc_rate(4), 0x0001_0000),
            (desc_rate(8), 0x8003_1555),
            (desc_rate(12), 0x0001_0000),
            (desc_rate(16), 0x0001_0000),
            (desc_rate(20), 0x0001_0000),
            (desc_rate(24), 0x0001_0000),
            (desc_rate(28), 0x0001_0000),
        ],
        "B0 max-rate image wrong"
    );
    if regs.written(0x7220) {
        return TestResult::Fail("B0 rate limit wrote credits past cfg.tcs");
    }

    // 2 TCs, min rate 2000 on TC0 at 10G, no PTP: max_weight 511; TC0
    // ceil(2000*511/10000) = 103, TC1 (511-103)/1 = 408; credits
    // max(8w, 255) = 824 (0x338) / 3264 (0xCC0); WSP data arbitration.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    hw.cfg.tcs = 2;
    hw.cfg.is_qos = true;
    hw.cfg.tc_mode = AqTcMode::Tcs8;
    hw.cfg.tc_min_rate = [2000, 0, 0, 0, 0, 0, 0, 0];
    hw.cfg.tc_min_rate_msk = 0b1;
    hw.aq_link_status.mbps = 10000;
    let _ = crate::hw_atl::b0::tc::hw_atl_b0_hw_init_tx_tc_rate_limit(&mut hw);
    check!(
        regs,
        [(0x7100, 1), (0x7110, 0x0338_0067), (0x7114, 0x0CC0_0198)],
        "B0 min-rate weights wrong"
    );

    // With PTP on, the MAC firmware owns the data arbitration mode: the
    // same min-rate config leaves 0x7100 untouched.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL_B0_CAPS_AQC107);
    hw.cfg.tcs = 2;
    hw.cfg.is_ptp = true;
    hw.cfg.tc_mode = AqTcMode::Tcs8;
    hw.cfg.tc_min_rate = [2000, 0, 0, 0, 0, 0, 0, 0];
    hw.cfg.tc_min_rate_msk = 0b1;
    hw.aq_link_status.mbps = 10000;
    let _ = crate::hw_atl::b0::tc::hw_atl_b0_hw_init_tx_tc_rate_limit(&mut hw);
    if regs.written(0x7100) || regs.get(0x7900) != 0 {
        return TestResult::Fail("B0 + PTP wrote the data arbitration mode or rate mode");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_b0_tc_rate_limit);

fn smoke_aqc_life_a2_tc_rate_limit() -> TestResult {
    // Antigua, 4 TCs, QoS + PTP, 8-TC mode, 1G link, min rates [100, 0,
    // 300, 0] (msk 0b0101), max rate 500 on TC3. max_weight 2^15-1 =
    // 32767: TC0 ceil(100*32767/1000) = 3277, TC2 ceil(300*32767/1000) =
    // 9831, sum 13108; TC1/TC3 (32767-13108)/2 = 9829. Credits max(2w,
    // 16352/4 = 4088): 6554, 19658, 19662, 19658. Data reg = credit << 16
    // | weight. Arbitration WSP even with PTP. TC3 limiter 10000*2^14/500
    // = 327680 = 20.0 at desc 12 (0x80140000).
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL2_CAPS_AQC113);
    hw.cfg.tcs = 4;
    hw.cfg.is_qos = true;
    hw.cfg.is_ptp = true;
    hw.cfg.tc_mode = AqTcMode::Tcs8;
    hw.cfg.tc_min_rate = [100, 0, 300, 0, 0, 0, 0, 0];
    hw.cfg.tc_min_rate_msk = 0b0101;
    hw.cfg.tc_max_rate = [0, 0, 0, 500, 0, 0, 0, 0];
    hw.aq_link_status.mbps = 1000;
    if crate::hw_atl2::hw::HW_ATL2_OPS
        .hw_tc_rate_limit_set(&mut hw)
        .is_err()
    {
        return TestResult::Fail("A2 rate limit failed");
    }
    check!(
        regs,
        [
            (0x7100, 1),
            (0x7900, 0x80),
            (0x7110, 0x199A_0CCD),
            (0x7114, 0x4CCA_2665),
            (0x7118, 0x4CCE_2667),
            (0x711C, 0x4CCA_2665),
            (0x7210, 0x00FF_001E),
            (0x721C, 0x00FF_001E),
            (desc_rate(0), 0x0001_0000),
            (desc_rate(4), 0x0001_0000),
            (desc_rate(8), 0x0001_0000),
            (desc_rate(12), 0x8014_0000),
            (desc_rate(16), 0x0001_0000),
            (desc_rate(28), 0x0001_0000),
        ],
        "A2 min/max-rate image wrong"
    );

    // No link: min rates are ignored — RR, data weight 0x640 / credit
    // 0xFFF0 (0xFFF00640), rate mode off without QoS.
    let regs = RegFile::new();
    let mut hw = hw_over(&regs, &crate::pci::HW_ATL2_CAPS_AQC113);
    hw.cfg.tcs = 2;
    hw.cfg.is_qos = false;
    hw.cfg.tc_mode = AqTcMode::Tcs8;
    hw.cfg.tc_min_rate = [100, 0, 0, 0, 0, 0, 0, 0];
    hw.cfg.tc_min_rate_msk = 0b1;
    hw.aq_link_status.mbps = 0;
    let _ = crate::hw_atl2::hw::tc::hw_atl2_hw_init_tx_tc_rate_limit(&mut hw);
    check!(
        regs,
        [
            (0x7100, 0),
            (0x7900, 0),
            (0x7110, 0xFFF0_0640),
            (0x7114, 0xFFF0_0640),
        ],
        "A2 no-link defaults wrong"
    );
    if regs.written(0x7118) {
        return TestResult::Fail("A2 rate limit wrote data credits past cfg.tcs");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_a2_tc_rate_limit);

// ── An AQC113 device: MIF boot + shared buffers ────────────────────
// From hw_atl2_utils.c / hw_atl2_utils_fw.c / hw_atl2_llh_internal.h:
//   HW_ATL2_MIF_BOOT_REG_ADR 0x3040: host REBOOT request bit 0; the
//     firmware answers BOOT_STARTED (bit 24) + FW_INIT_COMP_SUCCESS
//     (bit 31), or + BOOT_CODE_FAILED (bit 28).
//   HW_ATL2_MCP_HOST_REQ_INT_ADR 0x0F00 (READY bit 0).
//   Shared IN buffer at 0x12000 (fw_interface_in): mac_address in dwords
//     2-3, link_control in dword 4 (host mode bits [3:0]: ACTIVE 1,
//     SHUTDOWN 4).
//   Shared OUT buffer at 0x13000 (fw_interface_out): transaction_id in
//     dword 0 (stable when both halves match), version dword 1,
//     link_status dword 5 (rate [7:4], duplex bit 11), filter_caps
//     dwords 477-479.

const DEV_MIF_BOOT: u64 = 0x3040;
const DEV_SH_IN: u64 = 0x12000;
const DEV_SH_OUT: u64 = 0x13000;
const DEV_BOOT_STARTED: u32 = 1 << 24;
const DEV_BOOT_CODE_FAILED: u32 = 1 << 28;
const DEV_BOOT_COMPLETE: u32 = 1 << 31;
/// `link_control` host modes.
const DEV_HOST_MODE_ACTIVE: u32 = 1;
const DEV_HOST_MODE_SHUTDOWN: u32 = 4;
/// 2.5G (rate 4 << 4) full duplex (bit 11).
const DEV_LINK_2G5_FD: u32 = 0x0840;
/// `HW_ATL_GLB_CPU_SEM_ADR(HW_ATL2_FW_SM_ACT_RSLVR = 3)` = 0x3a0 + 3*4:
/// the Action Resolver Table semaphore, always granted (reads 1).
const DEV_SEM_ACT_RSLVR: u64 = 0x3AC;
/// `IFF_UP`.
const IFF_UP: u32 = 0x1;

struct A2Dev {
    bank: IrqSafeSpinLock<Vec<(u64, u32)>>,
    sh_in: IrqSafeSpinLock<Vec<u32>>,
    sh_out: IrqSafeSpinLock<Vec<u32>>,
    boot_fail: core::sync::atomic::AtomicBool,
    unplugged: core::sync::atomic::AtomicBool,
    reboots: core::sync::atomic::AtomicU32,
}

impl A2Dev {
    /// A booted AQC113: transaction counter stable at 1, FW 1.0 build
    /// 0x1234, 2.5G FD link, filter caps (l2 base 2, 38 filters, rslv
    /// base 5 / count 8), permanent MAC 52:54:00:ab:cd:ef.
    fn new() -> Arc<Self> {
        let mut out = alloc::vec![0u32; 512];
        out[0] = 0x0001_0001;
        out[1] = 0x1234_0001;
        out[5] = DEV_LINK_2G5_FD;
        out[477] = 0x0000_2602;
        out[479] = 0x0805_0000;
        let mut sh_in = alloc::vec![0u32; 16];
        sh_in[2] = 0xAB00_5452;
        sh_in[3] = 0x0000_EFCD;
        Arc::new(Self {
            bank: IrqSafeSpinLock::new(Vec::new()),
            sh_in: IrqSafeSpinLock::new(sh_in),
            sh_out: IrqSafeSpinLock::new(out),
            boot_fail: core::sync::atomic::AtomicBool::new(false),
            unplugged: core::sync::atomic::AtomicBool::new(false),
            reboots: core::sync::atomic::AtomicU32::new(0),
        })
    }
    fn host_mode(&self) -> u32 {
        self.sh_in.lock()[4] & 0xF
    }
    fn bank_get(&self, off: u64) -> u32 {
        self.bank
            .lock()
            .iter()
            .find(|(a, _)| *a == off)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
    fn bank_set(&self, off: u64, value: u32) {
        let mut bank = self.bank.lock();
        if let Some(slot) = bank.iter_mut().find(|(a, _)| *a == off) {
            slot.1 = value;
        } else {
            bank.push((off, value));
        }
    }
    fn reboots(&self) -> u32 {
        self.reboots.load(core::sync::atomic::Ordering::Acquire)
    }
}

impl RegIo for A2Dev {
    fn read32(&self, off: u64) -> u32 {
        if self.unplugged.load(core::sync::atomic::Ordering::Acquire) {
            return u32::MAX;
        }
        if (DEV_SH_IN..DEV_SH_IN + 16 * 4).contains(&off) {
            return self.sh_in.lock()[((off - DEV_SH_IN) / 4) as usize];
        }
        if (DEV_SH_OUT..DEV_SH_OUT + 512 * 4).contains(&off) {
            return self.sh_out.lock()[((off - DEV_SH_OUT) / 4) as usize];
        }
        if off == DEV_SEM_ACT_RSLVR {
            return 1;
        }
        self.bank_get(off)
    }
    fn write32(&self, off: u64, value: u32) {
        if self.unplugged.load(core::sync::atomic::Ordering::Acquire) {
            return;
        }
        if (DEV_SH_IN..DEV_SH_IN + 16 * 4).contains(&off) {
            self.sh_in.lock()[((off - DEV_SH_IN) / 4) as usize] = value;
            return;
        }
        if off == DEV_MIF_BOOT && value & 1 != 0 {
            self.reboots
                .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
            let fail = self.boot_fail.load(core::sync::atomic::Ordering::Acquire);
            self.bank_set(
                DEV_MIF_BOOT,
                DEV_BOOT_STARTED
                    | if fail {
                        DEV_BOOT_CODE_FAILED
                    } else {
                        DEV_BOOT_COMPLETE
                    },
            );
            return;
        }
        self.bank_set(off, value);
    }
}

/// An AQC113 `AqNic` over `dev` (no PCI function, no tasks, 64-slot
/// rings), after `aq_nic_cfg_start` + `aq_nic_ndev_init`.
fn a2_nic(dev: &Arc<A2Dev>) -> narf_lib::tcb_arena::TcbArc<crate::nic::AqNic> {
    a2_nic_parts(dev, None)
}

/// [`a2_nic`] with a PCI function (`pdev`).
fn a2_nic_parts(
    dev: &Arc<A2Dev>,
    pdev: Option<crate::pci::AqPciDev>,
) -> narf_lib::tcb_arena::TcbArc<crate::nic::AqNic> {
    let regs: Arc<dyn RegIo + Send + Sync> = dev.clone();
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x04C0, 0).expect("AQC113 board");
    let nic = narf_lib::tcb_arena::TcbArc::new(crate::nic::AqNic::new(
        board,
        AqHw::new(regs, board.caps),
        pdev,
        1,
    ));
    nic.disable_timer_tasks();
    nic.aq_nic_cfg_start();
    {
        let mut g = nic.lock();
        g.hw.cfg.rxds = 64;
        g.hw.cfg.txds = 64;
    }
    nic.aq_nic_ndev_init();
    nic
}

fn rings_allocated(nic: &crate::nic::AqNic) -> bool {
    nic.with_ring0(true, |r| r.size).is_some()
}

fn running(nic: &crate::nic::AqNic) -> bool {
    crate::netdev::netif_running(nic)
}

fn refuse_send(_: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    Err(())
}

/// Register a stand-in interface for `nic` (fixtures do not publish
/// through `register_netdev`: no send cookie, no TX pump) and bind the
/// admin target to it.
fn bind_iface(
    nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
    template: &str,
) -> alloc::string::String {
    let name = narf_net::iface::register(template, [0x02, 0, 0, 0, 0x1a, 0x01], refuse_send);
    nic.ndev.ifname.set(name.clone());
    crate::netdev::aq_ndev_install_admin_target(nic);
    name
}

fn iff_up(name: &str) -> bool {
    narf_net::iface::lookup(name).is_some_and(|e| e.link_up)
}

// ── admin up / down ────────────────────────────────────────────────

fn admin_up_down(
    dev: &Arc<A2Dev>,
    nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
    name: &str,
) -> TestResult {
    use crate::netdev::aq_ndev_admin_work;
    use core::sync::atomic::Ordering;
    // register_netdevice: down, nothing opened.
    if iff_up(name) || running(nic) || rings_allocated(nic) {
        return TestResult::Fail("interface not down after registration");
    }
    // Admin UP: the target records IFF_UP; the admin pass runs ndo_open.
    if !narf_net::iface::set_link_state(name, true) || !nic.admin_up.load(Ordering::Acquire) {
        return TestResult::Fail("admin UP did not reach the target");
    }
    if running(nic) {
        return TestResult::Fail("the transition opened the device in the caller's context");
    }
    let reboots = dev.reboots();
    if aq_ndev_admin_work(nic).is_err() || !running(nic) || !rings_allocated(nic) {
        return TestResult::Fail("admin pass did not run aq_ndev_open");
    }
    // aq_nic_init: hw_reset reboots the MIF once, link_control ACTIVE;
    // __dev_open then sets IFF_UP.
    if dev.reboots() != reboots + 1 || dev.host_mode() != DEV_HOST_MODE_ACTIVE {
        return TestResult::Fail("open did not reboot the firmware into ACTIVE");
    }
    if nic.lock().ndev.flags & IFF_UP == 0 {
        return TestResult::Fail("open did not set IFF_UP");
    }
    // A repeated pass is a no-op.
    if aq_ndev_admin_work(nic).is_err() || dev.reboots() != reboots + 1 || !running(nic) {
        return TestResult::Fail("a second admin pass re-opened the device");
    }
    // Admin DOWN: ndo_stop = aq_nic_stop + aq_nic_deinit(link down).
    narf_net::iface::set_link_state(name, false);
    if nic.admin_up.load(Ordering::Acquire) || !running(nic) {
        return TestResult::Fail("admin DOWN not recorded, or stopped in the caller");
    }
    if aq_ndev_admin_work(nic).is_err()
        || running(nic)
        || rings_allocated(nic)
        || dev.host_mode() != DEV_HOST_MODE_SHUTDOWN
    {
        return TestResult::Fail("admin pass did not run aq_ndev_close (FW SHUTDOWN)");
    }
    if nic.lock().ndev.flags & IFF_UP != 0 {
        return TestResult::Fail("close did not clear IFF_UP");
    }
    // dev_open failure (firmware reboot fails): no IFF_UP afterwards.
    dev.boot_fail.store(true, Ordering::Release);
    narf_net::iface::set_link_state(name, true);
    let r = aq_ndev_admin_work(nic);
    dev.boot_fail.store(false, Ordering::Release);
    if r != Err(crate::hw::NicError::FwFailed) {
        return TestResult::Fail("a failed open was not reported as -EIO");
    }
    if running(nic) || rings_allocated(nic) || iff_up(name) || nic.admin_up.load(Ordering::Acquire)
    {
        return TestResult::Fail("a failed open left IFF_UP set or the device running");
    }
    // __dev_open on a detached device: -ENODEV, IFF_UP cleared.
    crate::netdev::netif_device_detach(nic);
    narf_net::iface::set_link_state(name, true);
    let r = aq_ndev_admin_work(nic);
    crate::netdev::netif_device_attach(nic);
    if r != Err(crate::hw::NicError::NoDevice) || running(nic) || iff_up(name) {
        return TestResult::Fail("open of a detached device not refused with -ENODEV");
    }
    // And back up for real.
    narf_net::iface::set_link_state(name, true);
    if aq_ndev_admin_work(nic).is_err() || !running(nic) {
        return TestResult::Fail("re-open after the failures did not work");
    }
    TestResult::Pass
}

fn smoke_aqc_life_admin_up_down() -> TestResult {
    let dev = A2Dev::new();
    let nic = a2_nic(&dev);
    if nic.aq_nic_ndev_prepare().is_err() {
        return TestResult::Fail("aq_nic_ndev_prepare failed");
    }
    let name = bind_iface(&nic, "aqlife%d");
    let r = admin_up_down(&dev, &nic, &name);
    narf_net::iface::set_link_state(&name, false);
    let _ = crate::netdev::aq_ndev_admin_work(&nic);
    narf_net::iface::unregister(&name);
    r
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_admin_up_down);

fn smoke_aqc_life_admin_rebind_keeps_iff_up() -> TestResult {
    use core::sync::atomic::Ordering;
    // A re-registered name keeps IFF_UP without a transition; the newly
    // bound target observes it once and requests the open.
    let dev = A2Dev::new();
    let first = a2_nic(&dev);
    let name = bind_iface(&first, "aqrebind%d");
    narf_net::iface::set_link_state(&name, true);
    let second = a2_nic(&dev);
    second.ndev.ifname.set(name.clone());
    crate::netdev::aq_ndev_install_admin_target(&second);
    let observed = second.admin_up.load(Ordering::Acquire);
    // The new target owns the registration: DOWN reaches it, not the
    // old receiver.
    first.admin_up.store(true, Ordering::Release);
    narf_net::iface::set_link_state(&name, false);
    let routed = !second.admin_up.load(Ordering::Acquire) && first.admin_up.load(Ordering::Acquire);
    narf_net::iface::unregister(&name);
    if !observed {
        return TestResult::Fail("preserved IFF_UP not observed by the rebound target");
    }
    if !routed {
        return TestResult::Fail("DOWN did not go to the rebound target only");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_life_admin_rebind_keeps_iff_up
);

// ── mqprio (aq_ndo_setup_tc → aq_nic_setup_tc_mqprio) ──────────────

fn mqprio(num_tc: u8, map: [u8; 8], flags: u32) -> narf_net::nic::Mqprio {
    let mut m = narf_net::nic::Mqprio {
        num_tc,
        prio_tc_map: [0; 16],
        hw: 1,
        count: [0; 16],
        offset: [0; 16],
        mode: 0,
        shaper: 0,
        flags,
        min_rate: [0; 16],
        max_rate: [0; 16],
        preemptible_tcs: 0,
    };
    m.prio_tc_map[..8].copy_from_slice(&map);
    m
}

fn tc_change(
    dev: &Arc<A2Dev>,
    nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
    name: &str,
) -> TestResult {
    use crate::hw::NicError;
    use crate::netdev::aq_ndev_admin_work;
    // aq_ndo_setup_tc(TC_SETUP_QDISC_MQPRIO) (lane fw's ethtool.rs entry).
    let aq_ndo_setup_tc = |nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
                           m: &narf_net::nic::Mqprio| {
        crate::ethtool::aq_ndo_setup_tc_mqprio(nic, &mut { *m })
    };
    // aq_validate_mqprio_opt: 3 TCs (not a power of two), 16 TCs (over
    // min(tcs_max 8, AQ_CFG_TCS_MAX 8)): -EOPNOTSUPP.
    if aq_ndo_setup_tc(nic, &mqprio(3, [0; 8], 0)) != Err(NicError::NotSupported)
        || aq_ndo_setup_tc(nic, &mqprio(16, [0; 8], 0)) != Err(NicError::NotSupported)
    {
        return TestResult::Fail("invalid TC counts accepted");
    }
    narf_net::iface::set_link_state(name, true);
    if aq_ndev_admin_work(nic).is_err() || !running(nic) {
        return TestResult::Fail("could not open the device");
    }
    // 4 TCs, shaper max rates in bytes/s: 125e6 → 1000 Mbit/s, 625e3 →
    // 5 Mbit/s → raised to the 10 Mbit/s minimum. TC_MQPRIO_F_MAX_RATE
    // = 0x8; min rates (0x4) are Antigua-only and accepted here: 2.5e6
    // → 20, 1.25e6 → 10 → raised to 20.
    let mut m = mqprio(4, [0, 0, 1, 1, 2, 2, 3, 3], 0x8 | 0x4);
    m.max_rate[0] = 125_000_000;
    m.max_rate[2] = 625_000;
    m.min_rate[1] = 2_500_000;
    m.min_rate[3] = 1_250_000;
    let reboots = dev.reboots();
    if aq_ndo_setup_tc(nic, &m).is_err() {
        return TestResult::Fail("4-TC mqprio refused");
    }
    {
        let g = nic.lock();
        let c = &g.hw.cfg;
        if c.tcs != 4 || !c.is_qos || c.is_ptp || c.prio_tc_map != [0, 0, 1, 1, 2, 2, 3, 3] {
            return TestResult::Fail("4-TC cfg: tcs / is_qos / is_ptp / map wrong");
        }
        if c.tc_max_rate[..4] != [1000, 0, 10, 0] {
            return TestResult::Fail("max rates not bytes/s / 125000 with the 10 Mbit/s floor");
        }
        if c.tc_min_rate[..4] != [0, 20, 0, 20] || c.tc_min_rate_msk != 0b1010 {
            return TestResult::Fail("min rates / mask wrong");
        }
        if g.ndev.num_tc != 4 {
            return TestResult::Fail("netdev_set_num_tc not applied");
        }
    }
    // dev_close + dev_open: one firmware reboot, back running with
    // IFF_UP, and the Antigua 4-TC buffers programmed (TX 128/4 = 32,
    // RX 172/4 = 43).
    if !running(nic) || !iff_up(name) || dev.reboots() != reboots + 1 {
        return TestResult::Fail("TC change did not close and re-open the device");
    }
    if dev.bank_get(0x7910) != 32 || dev.bank_get(0x5740) != 43 {
        return TestResult::Fail("re-open did not program the 4-TC buffers");
    }
    // The same configuration again is a no-op.
    if aq_ndo_setup_tc(nic, &m).is_err() || dev.reboots() != reboots + 1 {
        return TestResult::Fail("an unchanged TC count re-opened the device");
    }
    // Delete (all zero): one TC, QoS off, PTP back, the zero map.
    if aq_ndo_setup_tc(nic, &mqprio(0, [0; 8], 0)).is_err() {
        return TestResult::Fail("mqprio delete refused");
    }
    {
        let g = nic.lock();
        let c = &g.hw.cfg;
        if c.tcs != 1 || c.is_qos || !c.is_ptp || c.prio_tc_map != [0; 8] {
            return TestResult::Fail("delete did not restore one TC with PTP");
        }
    }
    // A second delete with QoS off is a no-op.
    let reboots = dev.reboots();
    if aq_ndo_setup_tc(nic, &mqprio(0, [0; 8], 0)).is_err() || dev.reboots() != reboots {
        return TestResult::Fail("delete with QoS off re-opened the device");
    }
    // While down, the change only edits the configuration.
    narf_net::iface::set_link_state(name, false);
    let _ = aq_ndev_admin_work(nic);
    let reboots = dev.reboots();
    if aq_ndo_setup_tc(nic, &mqprio(8, [0, 1, 2, 3, 4, 5, 6, 7], 0)).is_err()
        || running(nic)
        || iff_up(name)
        || dev.reboots() != reboots
        || nic.lock().hw.cfg.tcs != 8
    {
        return TestResult::Fail("TC change on a down device opened it");
    }
    TestResult::Pass
}

fn smoke_aqc_life_mqprio_tc_change() -> TestResult {
    let dev = A2Dev::new();
    let nic = a2_nic(&dev);
    if nic.aq_nic_ndev_prepare().is_err() {
        return TestResult::Fail("aq_nic_ndev_prepare failed");
    }
    let name = bind_iface(&nic, "aqtc%d");
    let r = tc_change(&dev, &nic, &name);
    narf_net::iface::set_link_state(&name, false);
    let _ = crate::netdev::aq_ndev_admin_work(&nic);
    narf_net::iface::unregister(&name);
    if r != TestResult::Pass {
        return r;
    }
    // Minimum rates need Antigua (ATL_HW_IS_CHIP_FEATURE(ANTIGUA), set by
    // hw_atl2_utils_initfw): an AQC107 refuses them, max rates pass.
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x07B1, 0).expect("AQC107 board");
    let regs: Arc<dyn RegIo + Send + Sync> = RegFile::new();
    let b0 = crate::nic::AqNic::new(board, AqHw::new(regs, board.caps), None, 1);
    if crate::ethtool::aq_validate_mqprio_opt(&b0.lock(), &mqprio(2, [0; 8], 0x4), 2)
        != Err(crate::hw::NicError::NotSupported)
        || crate::ethtool::aq_validate_mqprio_opt(&b0.lock(), &mqprio(2, [0; 8], 0x8), 2).is_err()
    {
        return TestResult::Fail("B0 min-rate / max-rate validation wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_mqprio_tc_change);

fn smoke_aqc_life_nic_control_mqprio_reports_tc_queues() -> TestResult {
    use narf_net::nic::NicControl;
    // NicControl::setup_tc_mqprio → aq_ndo_setup_tc; the reply carries
    // aq_nic_start's netdev_set_tc_queue(i, aq_vecs, aq_vecs * i): one
    // vector here, so TC i is (count 1, offset i).
    let dev = A2Dev::new();
    let nic = a2_nic(&dev);
    if nic.aq_nic_ndev_prepare().is_err() {
        return TestResult::Fail("aq_nic_ndev_prepare failed");
    }
    let name = bind_iface(&nic, "aqtcq%d");
    narf_net::iface::set_link_state(&name, true);
    let _ = crate::netdev::aq_ndev_admin_work(&nic);
    let adapter = crate::netdev::AqNetIf { nic: nic.clone() };
    let mut m = mqprio(2, [0, 0, 0, 0, 1, 1, 1, 1], 0);
    let r = adapter.setup_tc_mqprio(&mut m);
    let mut bad = mqprio(5, [0; 8], 0);
    let refused = adapter.setup_tc_mqprio(&mut bad);
    narf_net::iface::set_link_state(&name, false);
    let _ = crate::netdev::aq_ndev_admin_work(&nic);
    narf_net::iface::unregister(&name);
    if r.is_err() || m.count[..2] != [1, 1] || m.offset[..2] != [0, 1] {
        return TestResult::Fail("mqprio reply does not carry the driver's TC queues");
    }
    // -EOPNOTSUPP (95) for a non-power-of-two count.
    if refused != Err(95) {
        return TestResult::Fail("5 TCs not refused with -EOPNOTSUPP");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_life_nic_control_mqprio_reports_tc_queues
);

// ── A recording firmware: aq_a2_fw_ops, with deinit / set_power logged ─

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum FwCall {
    Deinit,
    /// `set_power(power_state, mac)`.
    SetPower(u32, [u8; 6]),
}

static FW_LOG: IrqSafeSpinLock<Vec<FwCall>> = IrqSafeSpinLock::new(Vec::new());

fn fw_log() -> Vec<FwCall> {
    FW_LOG.lock().clone()
}

/// Forwards to `aq_a2_fw_ops`; `deinit` and `set_power` are logged
/// (`set_power`'s body is lane fw's: the call itself is what the
/// lifecycle decides).
struct RecFw;
static REC_FW: RecFw = RecFw;

impl crate::hw::FwOps for RecFw {
    fn name(&self) -> &'static str {
        "rec_fw"
    }
    fn supports(&self, op: crate::hw::FwOp) -> bool {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.supports(op)
    }
    fn init(&self, hw: &mut AqHw) -> crate::hw::AqResult {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.init(hw)
    }
    fn deinit(&self, hw: &mut AqHw) -> crate::hw::AqResult {
        FW_LOG.lock().push(FwCall::Deinit);
        crate::hw_atl2::fw::AQ_A2_FW_OPS.deinit(hw)
    }
    fn renegotiate(&self, hw: &mut AqHw) -> crate::hw::AqResult {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.renegotiate(hw)
    }
    fn get_mac_permanent(&self, hw: &mut AqHw) -> crate::hw::AqResult<[u8; 6]> {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.get_mac_permanent(hw)
    }
    fn set_link_speed(&self, hw: &mut AqHw, speed: u32) -> crate::hw::AqResult {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.set_link_speed(hw, speed)
    }
    fn set_state(&self, hw: &mut AqHw, state: crate::hw::FwState) -> crate::hw::AqResult {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.set_state(hw, state)
    }
    fn update_link_status(&self, hw: &mut AqHw) -> crate::hw::AqResult {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.update_link_status(hw)
    }
    fn update_stats(&self, hw: &mut AqHw) -> crate::hw::AqResult {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.update_stats(hw)
    }
    fn get_flow_control(&self, hw: &mut AqHw) -> crate::hw::AqResult<u32> {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.get_flow_control(hw)
    }
    fn set_flow_control(&self, hw: &mut AqHw) -> crate::hw::AqResult {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.set_flow_control(hw)
    }
    fn set_phyloopback(&self, hw: &mut AqHw, mode: u32, enable: bool) -> crate::hw::AqResult {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.set_phyloopback(hw, mode, enable)
    }
    fn set_downshift(&self, hw: &mut AqHw, counter: u32) -> crate::hw::AqResult {
        crate::hw_atl2::fw::AQ_A2_FW_OPS.set_downshift(hw, counter)
    }
    fn set_power(&self, _hw: &mut AqHw, power_state: u32, mac: &[u8; 6]) -> crate::hw::AqResult {
        FW_LOG.lock().push(FwCall::SetPower(power_state, *mac));
        Ok(())
    }
}

/// A prepared AQC113 fixture NIC whose firmware ops record, bound to a
/// stand-in interface.
fn rec_nic(
    dev: &Arc<A2Dev>,
    template: &str,
) -> Option<(
    narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
    alloc::string::String,
)> {
    let nic = a2_nic(dev);
    nic.aq_nic_ndev_prepare().ok()?;
    nic.lock().hw.fw_ops = Some(&REC_FW);
    let name = bind_iface(&nic, template);
    Some((nic, name))
}

fn open(nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>, name: &str) -> bool {
    narf_net::iface::set_link_state(name, true);
    crate::netdev::aq_ndev_admin_work(nic).is_ok() && running(nic)
}

fn teardown(nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>, name: &str) {
    crate::netdev::netif_device_attach(nic);
    narf_net::iface::set_link_state(name, false);
    let _ = crate::netdev::aq_ndev_admin_work(nic);
    narf_net::iface::unregister(name);
}

/// The fixture MAC (`fw_interface_in.mac_address`).
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF];
/// `AQ_HW_POWER_STATE_D0` / `_D3`.
const D0: u32 = 0;
const D3: u32 = 3;

// ── suspend / resume (aq_pm_ops) ───────────────────────────────────

fn pm_running_wol(
    dev: &Arc<A2Dev>,
    nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
) -> TestResult {
    use crate::pci::{aq_pm_resume_restore, aq_pm_suspend_poweroff};
    // AQ_CFG_WOL_MODES = WAKE_MAGIC: aq_nic_deinit(link_down = !wol)
    // leaves the firmware up; set_power(D3, dev_addr) arms WoL.
    if nic.lock().hw.cfg.wol != 1 << 5 {
        return TestResult::Fail("default WoL is not WAKE_MAGIC");
    }
    FW_LOG.lock().clear();
    if aq_pm_suspend_poweroff(nic).is_err() {
        return TestResult::Fail("suspend failed");
    }
    if fw_log() != [FwCall::SetPower(D3, MAC)] || dev.host_mode() != DEV_HOST_MODE_ACTIVE {
        return TestResult::Fail("WoL suspend: expected set_power(D3) only, firmware still active");
    }
    if nic.lock().power_state != D3
        || crate::netdev::netif_device_present(nic)
        || rings_allocated(nic)
        || !running(nic)
    {
        return TestResult::Fail("suspend: D3 / detached / rings freed / still running expected");
    }
    // Resume: aq_nic_init (one reboot) + aq_nic_start, attached, D0.
    let reboots = dev.reboots();
    FW_LOG.lock().clear();
    if aq_pm_resume_restore(nic).is_err() {
        return TestResult::Fail("resume failed");
    }
    if dev.reboots() != reboots + 1
        || !crate::netdev::netif_device_present(nic)
        || !rings_allocated(nic)
        || nic.lock().power_state != D0
        || !fw_log().is_empty()
    {
        return TestResult::Fail("resume did not re-init and restart the device");
    }
    TestResult::Pass
}

fn pm_running_no_wol(
    dev: &Arc<A2Dev>,
    nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
) -> TestResult {
    // WoL off: deinit with the link down (firmware SHUTDOWN), then
    // set_power(D3).
    nic.lock().hw.cfg.wol = 0;
    FW_LOG.lock().clear();
    let r = crate::pci::aq_pm_freeze(nic);
    if r.is_err()
        || fw_log() != [FwCall::Deinit, FwCall::SetPower(D3, MAC)]
        || dev.host_mode() != DEV_HOST_MODE_SHUTDOWN
    {
        return TestResult::Fail("non-WoL freeze: expected deinit then set_power(D3)");
    }
    if crate::pci::aq_pm_thaw(nic).is_err() || dev.host_mode() != DEV_HOST_MODE_ACTIVE {
        return TestResult::Fail("thaw did not bring the firmware back");
    }
    TestResult::Pass
}

fn pm_down(
    dev: &Arc<A2Dev>,
    nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
    name: &str,
) -> TestResult {
    // Admin down, WoL armed: no stop, no firmware deinit, set_power(D3);
    // resume only re-attaches (power_state stays D3 until the next
    // aq_nic_init, as in Linux).
    nic.lock().hw.cfg.wol = 1 << 5;
    narf_net::iface::set_link_state(name, false);
    let _ = crate::netdev::aq_ndev_admin_work(nic);
    FW_LOG.lock().clear();
    let reboots = dev.reboots();
    if crate::pci::aq_pm_suspend_poweroff(nic).is_err() || fw_log() != [FwCall::SetPower(D3, MAC)] {
        return TestResult::Fail("down suspend: expected set_power(D3) only");
    }
    if crate::pci::aq_pm_resume_restore(nic).is_err()
        || running(nic)
        || dev.reboots() != reboots
        || !crate::netdev::netif_device_present(nic)
        || nic.lock().power_state != D3
    {
        return TestResult::Fail("down resume: re-opened, or not re-attached");
    }
    TestResult::Pass
}

fn pm_resume_failure(
    dev: &Arc<A2Dev>,
    nic: &narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
    name: &str,
) -> TestResult {
    use core::sync::atomic::Ordering;
    // The firmware reboot fails on resume: -EIO, aq_nic_deinit(true)
    // (firmware deinit), the device stays detached.
    if !open(nic, name) {
        return TestResult::Fail("could not open");
    }
    let _ = crate::pci::aq_pm_suspend_poweroff(nic);
    dev.boot_fail.store(true, Ordering::Release);
    FW_LOG.lock().clear();
    let r = crate::pci::aq_pm_resume_restore(nic);
    dev.boot_fail.store(false, Ordering::Release);
    if r != Err(crate::hw::NicError::FwFailed)
        || fw_log() != [FwCall::Deinit]
        || crate::netdev::netif_device_present(nic)
        || rings_allocated(nic)
    {
        return TestResult::Fail("failed resume: expected -EIO, deinit, still detached");
    }
    TestResult::Pass
}

fn smoke_aqc_life_suspend_resume() -> TestResult {
    let dev = A2Dev::new();
    let Some((nic, name)) = rec_nic(&dev, "aqpm%d") else {
        return TestResult::Fail("fixture NIC prepare failed");
    };
    let mut r = if open(&nic, &name) {
        pm_running_wol(&dev, &nic)
    } else {
        TestResult::Fail("could not open")
    };
    if r == TestResult::Pass {
        r = pm_running_no_wol(&dev, &nic);
    }
    if r == TestResult::Pass {
        r = pm_down(&dev, &nic, &name);
    }
    if r == TestResult::Pass {
        r = pm_resume_failure(&dev, &nic, &name);
    }
    teardown(&nic, &name);
    r
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_suspend_resume);

fn smoke_aqc_life_pm_ops_adapter() -> TestResult {
    use narf_power::device_pm::{DevicePmError, DevicePmOps};
    // aq_pm_ops through narf_power: suspend/poweroff/freeze quiesce,
    // resume/restore/thaw restart; a busy rtnl refuses (-EBUSY aborts
    // the transition); a removed NIC is a no-op.
    let dev = A2Dev::new();
    let Some((nic, name)) = rec_nic(&dev, "aqpmops%d") else {
        return TestResult::Fail("fixture NIC prepare failed");
    };
    let ops = crate::pci::AqPmOps(TcbArc::downgrade(&nic));
    let mut r = TestResult::Pass;
    if !open(&nic, &name) {
        r = TestResult::Fail("could not open");
    }
    for (quiesce, wake) in [
        (
            DevicePmOps::suspend as fn(&crate::pci::AqPmOps) -> _,
            DevicePmOps::resume as fn(&_) -> _,
        ),
        (DevicePmOps::freeze, DevicePmOps::thaw),
        (DevicePmOps::poweroff, DevicePmOps::restore),
    ] {
        if r != TestResult::Pass {
            break;
        }
        FW_LOG.lock().clear();
        if quiesce(&ops).is_err() || fw_log() != [FwCall::SetPower(D3, MAC)] {
            r = TestResult::Fail("adapter quiesce did not run aq_suspend_common");
        } else if wake(&ops).is_err() || !rings_allocated(&nic) {
            r = TestResult::Fail("adapter wake did not run atl_resume_common");
        }
    }
    if r == TestResult::Pass {
        let held = nic.rtnl_lock();
        let busy = ops.suspend();
        drop(held);
        if busy != Err(DevicePmError::Busy) || !rings_allocated(&nic) {
            r = TestResult::Fail("suspend under a held rtnl was not refused as busy");
        }
    }
    teardown(&nic, &name);
    drop(nic);
    if r == TestResult::Pass && (ops.suspend().is_err() || ops.resume().is_err()) {
        r = TestResult::Fail("ops on a dropped NIC not a no-op");
    }
    r
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_pm_ops_adapter);

// ── shutdown (aq_pci_shutdown → aq_nic_shutdown) ───────────────────

// `pci_wake_from_d3` itself is the PCI core's (`narf_power::pci_pm`); the
// driver-side wiring fixtures are in `w2_pm_tests.rs`.
#[path = "w2_pm_tests.rs"]
mod w2_pm;

fn smoke_aqc_life_shutdown() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_bus::SystemState;
    // aq_nic_shutdown: detach, stop when running, aq_nic_deinit(!wol),
    // then aq_nic_set_power — which at shutdown (power_state still D0)
    // only calls the firmware when WoL is configured.
    let dev = A2Dev::new();
    let Some((nic, name)) = rec_nic(&dev, "aqshut%d") else {
        return TestResult::Fail("fixture NIC prepare failed");
    };
    let mut r = TestResult::Pass;
    // Running, WoL armed: set_power(D0, mac), firmware not deinitialised.
    if !open(&nic, &name) {
        r = TestResult::Fail("could not open");
    } else {
        FW_LOG.lock().clear();
        crate::pci::aq_pci_shutdown(&nic, SystemState::PowerOff);
        if fw_log() != [FwCall::SetPower(D0, MAC)]
            || dev.host_mode() != DEV_HOST_MODE_ACTIVE
            || crate::netdev::netif_device_present(&nic)
            || rings_allocated(&nic)
        {
            r = TestResult::Fail("WoL shutdown: expected detach, stop, set_power(D0) only");
        }
    }
    // Running, no WoL: firmware deinit (SHUTDOWN), no set_power.
    if r == TestResult::Pass {
        crate::netdev::netif_device_attach(&nic);
        let _ = crate::pci::aq_pm_resume_restore(&nic);
        nic.lock().hw.cfg.wol = 0;
        FW_LOG.lock().clear();
        crate::pci::aq_pci_shutdown(&nic, SystemState::Restart);
        if fw_log() != [FwCall::Deinit] || dev.host_mode() != DEV_HOST_MODE_SHUTDOWN {
            r = TestResult::Fail("non-WoL shutdown: expected deinit only");
        }
    }
    // Down, WoL armed: nothing to stop; deinit(false) + set_power(D0).
    if r == TestResult::Pass {
        crate::netdev::netif_device_attach(&nic);
        narf_net::iface::set_link_state(&name, false);
        let _ = crate::netdev::aq_ndev_admin_work(&nic);
        nic.lock().hw.cfg.wol = 1 << 5;
        FW_LOG.lock().clear();
        let reboots = dev.reboots();
        crate::pci::aq_pci_shutdown(&nic, SystemState::PowerOff);
        if fw_log() != [FwCall::SetPower(D0, MAC)] || dev.reboots() != reboots {
            r = TestResult::Fail("down shutdown: expected set_power(D0) only");
        }
    }
    // Surprise removal while running: aq_nic_stop fails with -ENXIO
    // (hw_stop's descriptor-cache invalidate) and the shutdown ends there.
    if r == TestResult::Pass {
        crate::netdev::netif_device_attach(&nic);
        if !open(&nic, &name) {
            r = TestResult::Fail("could not re-open");
        } else {
            dev.unplugged.store(true, Ordering::Release);
            FW_LOG.lock().clear();
            crate::pci::aq_pci_shutdown(&nic, SystemState::PowerOff);
            dev.unplugged.store(false, Ordering::Release);
            if !fw_log().is_empty() || crate::netdev::netif_device_present(&nic) {
                r = TestResult::Fail("unplugged shutdown went past the failed stop");
            }
        }
    }
    teardown(&nic, &name);
    r
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_shutdown);

// ── remove (aq_pci_remove) ─────────────────────────────────────────

/// A prepared, recording fixture NIC published through the real
/// `register_netdev` (with a send cookie no controller owns) and its
/// `aq_pm_ops`, as `aq_pci_probe` leaves it.
fn registered_nic(dev: &Arc<A2Dev>) -> Option<narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>> {
    let nic = a2_nic(dev);
    nic.aq_nic_ndev_prepare().ok()?;
    nic.lock().hw.fw_ops = Some(&REC_FW);
    nic.ndev
        .cookie
        .store(usize::MAX - 1, core::sync::atomic::Ordering::Release);
    crate::netdev::register_netdev(&nic).ok()?;
    narf_power::device_pm::register_device_pm_ops(
        nic.ifname(),
        TcbArc::new(crate::pci::AqPmOps(TcbArc::downgrade(&nic))),
    );
    Some(nic)
}

fn in_registry(name: &str) -> bool {
    narf_net::registry().with_interface(name, |_| ()).is_some()
}

fn pm_registered(name: &str) -> bool {
    narf_power::device_pm::registered_devices()
        .iter()
        .any(|e| e.name == name)
}

fn smoke_aqc_life_remove() -> TestResult {
    use core::sync::atomic::Ordering;
    let dev = A2Dev::new();
    let Some(nic) = registered_nic(&dev) else {
        return TestResult::Fail("fixture register_netdev failed");
    };
    let name = nic.ifname();
    // Registered down, with the admin target, the registry adapter and
    // the PM ops.
    if narf_net::iface::lookup(name).is_none_or(|e| e.link_up)
        || !in_registry(name)
        || !pm_registered(name)
    {
        crate::pci::aq_pci_remove_nic(&nic);
        return TestResult::Fail("register_netdev did not publish a down interface");
    }
    narf_net::iface::set_link_state(name, true);
    if crate::netdev::aq_ndev_admin_work(&nic).is_err() || !running(&nic) {
        crate::pci::aq_pci_remove_nic(&nic);
        return TestResult::Fail("could not open the registered interface");
    }
    // The open bound queue 0's zero-copy TX pool; remove must free it.
    let had_pool = nic.ndev.tx_pool(0).is_some();
    // aq_pci_remove: unregister_netdev closes (firmware deinit with the
    // link down), the name and the adapter go, PM ops withdrawn, rings
    // and vectors freed, the IPC rings released, detached.
    FW_LOG.lock().clear();
    crate::pci::aq_pci_remove_nic(&nic);
    if !had_pool || nic.ndev.tx_pool(0).is_some() {
        return TestResult::Fail("remove did not free the TX pools");
    }
    if running(&nic) || fw_log() != [FwCall::Deinit] || dev.host_mode() != DEV_HOST_MODE_SHUTDOWN {
        return TestResult::Fail("remove did not close the running device");
    }
    if narf_net::iface::lookup(name).is_some() || in_registry(name) || pm_registered(name) {
        return TestResult::Fail("remove left the interface, adapter or PM ops registered");
    }
    if nic.lock().aq_vecs() != 0
        || crate::netdev::netif_device_present(&nic)
        || nic.ndev.tx_ipc_ring.lock().is_some()
        || !nic.removed.load(Ordering::Acquire)
    {
        return TestResult::Fail("remove left vectors, presence or the IPC rings");
    }
    // Idempotent.
    crate::pci::aq_pci_remove_nic(&nic);
    if fw_log() != [FwCall::Deinit] {
        return TestResult::Fail("a second remove touched the device");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_remove);

fn smoke_aqc_life_remove_after_surprise_unplug() -> TestResult {
    use core::sync::atomic::Ordering;
    // Hot-unplug: every read is all-ones, so aq_hw_read_reg sets
    // AQ_HW_FLAG_ERR_UNPLUG, the close's stop fails with -ENXIO, and
    // aq_nic_deinit skips the firmware deinit (pci_device_is_present).
    let dev = A2Dev::new();
    let Some(nic) = registered_nic(&dev) else {
        return TestResult::Fail("fixture register_netdev failed");
    };
    let name = nic.ifname();
    narf_net::iface::set_link_state(name, true);
    let opened = crate::netdev::aq_ndev_admin_work(&nic).is_ok();
    // Carrier up, then the function vanishes: an all-ones read latches
    // hw.flags, and the next service pass must propagate it to the NIC
    // flags, drop the carrier (TX-stop), end the service timer and
    // touch no firmware mailbox.
    crate::netdev::netif_carrier_on(&nic);
    dev.unplugged.store(true, Ordering::Release);
    let _ = nic.lock().hw.read32(0);
    FW_LOG.lock().clear();
    let gen = nic.service_generation();
    if nic.aq_nic_service_task(gen)
        || crate::netdev::netif_carrier_ok(&nic)
        || !nic.flags_test(crate::hw::AQ_NIC_FLAG_ERR_UNPLUG)
        || !fw_log().is_empty()
    {
        return TestResult::Fail("service task did not propagate unplug / stop");
    }
    FW_LOG.lock().clear();
    crate::pci::aq_pci_remove_nic(&nic);
    if !opened {
        return TestResult::Fail("could not open");
    }
    if !fw_log().is_empty() || running(&nic) || narf_net::iface::lookup(name).is_some() {
        return TestResult::Fail("unplugged remove: firmware touched or interface left behind");
    }
    if nic.lock().hw.err_from_flags() != Err(crate::hw::NicError::Unplugged) {
        return TestResult::Fail("unplug not latched as -ENXIO");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_life_remove_after_surprise_unplug
);

// ── platform_get_ethdev_address ────────────────────────────────────

fn smoke_aqc_life_of_get_mac_address() -> TestResult {
    use crate::pci::of_get_mac_address;
    // of_get_mac_addr: the property must be ETH_ALEN (6) bytes and
    // is_valid_ether_addr (not multicast, not all-zero); "mac-address"
    // wins over "local-mac-address" over "address".
    let good: &[u8] = &[0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let other: &[u8] = &[0x00, 0x17, 0xb6, 0x01, 0x02, 0x03];
    let short: &[u8] = &[0x02, 0x11, 0x22, 0x33, 0x44];
    let mcast: &[u8] = &[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
    let zero: &[u8] = &[0; 6];
    let pick = |props: &[(&'static str, &'static [u8])]| of_get_mac_address(props.iter().copied());
    // (DT properties, expected MAC) — one row per `of_get_mac_address` case.
    #[allow(clippy::type_complexity)]
    let cases: [(&[(&str, &[u8])], Option<&[u8]>); 7] = [
        (
            &[("mac-address", good), ("local-mac-address", other)],
            Some(good),
        ),
        (
            &[("local-mac-address", other), ("mac-address", good)],
            Some(good),
        ),
        (
            &[("mac-address", short), ("local-mac-address", other)],
            Some(other),
        ),
        (
            &[("mac-address", mcast), ("local-mac-address", other)],
            Some(other),
        ),
        (&[("reg", good), ("address", other)], Some(other)),
        (&[("mac-address", zero)], None),
        (&[("compatible", b"pci1d6a,4c0")], None),
    ];
    for (props, want) in cases {
        if pick(props).as_ref().map(|a| &a[..]) != want {
            return TestResult::Fail("of_get_mac_address property choice differs from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_of_get_mac_address);

/// TX watchdog (fake clock): pending TX first seen arms the timer,
/// unchanged for the timeout warns once, still unchanged next pass
/// resets; progress re-arms and a drained ring clears.
fn smoke_aqc_life_tx_watchdog_step() -> TestResult {
    use crate::nic::{aq_tx_watch_step, AqTxWatchAction as A};
    // Ring 3, sw_head 0, hw_head 0, sw_tail 5 (pending), timeout 1000.
    let (s, a) = aq_tx_watch_step(None, 3, 0, 0, 5, 10_000, 1000);
    if a != A::None || s.is_none() {
        return TestResult::Fail("watchdog first sighting not armed");
    }
    let (s, a) = aq_tx_watch_step(s, 3, 0, 0, 5, 10_500, 1000);
    if a != A::None {
        return TestResult::Fail("watchdog warned before timeout");
    }
    let (s, a) = aq_tx_watch_step(s, 3, 0, 0, 5, 11_000, 1000);
    if a != A::Warn {
        return TestResult::Fail("watchdog did not warn at timeout");
    }
    let (s, a) = aq_tx_watch_step(s, 3, 0, 0, 5, 12_000, 1000);
    if a != A::Reset {
        return TestResult::Fail("watchdog did not reset after warning");
    }
    // Progress (hw_head moved) re-arms instead of resetting.
    let (s, a) = aq_tx_watch_step(s, 3, 0, 2, 5, 12_000, 1000);
    if a != A::None || s.is_none_or(|w| w.warned) {
        return TestResult::Fail("watchdog progress did not re-arm");
    }
    // Drained: snapshot clears.
    let (s, a) = aq_tx_watch_step(s, 3, 5, 5, 5, 13_000, 1000);
    if a != A::None || s.is_some() {
        return TestResult::Fail("watchdog drained ring not cleared");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_tx_watchdog_step);

/// Poll-error backoff: an errored pass counts consecutive errors and
/// completes NAPI without re-arming (the watchdog retries/escalates);
/// a clean pass clears the count.
fn smoke_aqc_life_poll_error_backoff() -> TestResult {
    let dev = A2Dev::new();
    let nic = a2_nic(&dev);
    let cfg = nic.lock().hw.cfg.clone();
    let mut v = crate::vec::AqVec::alloc(0, &cfg);
    let _ = v.napi.napi_enable();
    let err_pass = crate::vec::AqVecPass {
        work_done: 0,
        was_tx_cleaned: true,
        refill: 0,
        error: true,
    };
    for want in [1, 2] {
        let _ = v.napi.napi_schedule();
        let mut g = nic.lock();
        let ops = g.aq_hw_ops;
        v.poll_refill(ops, &mut g.hw, 64, err_pass);
        if v.poll_errors != want || v.napi.is_scheduled() {
            return TestResult::Fail("poll error not counted / NAPI not completed");
        }
    }
    let _ = v.napi.napi_schedule();
    {
        let mut g = nic.lock();
        let ops = g.aq_hw_ops;
        v.poll_refill(
            ops,
            &mut g.hw,
            64,
            crate::vec::AqVecPass {
                error: false,
                ..err_pass
            },
        );
    }
    if v.poll_errors != 0 {
        return TestResult::Fail("clean poll did not clear poll_errors");
    }
    v.napi.napi_disable();
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_poll_error_backoff);

/// Probe BAR0 validation: memory, assigned, and at least the family
/// minimum (Atl 0x10000, Atl2 0x14000 — its shared buffers end at
/// 0x13800); an I/O BAR, an unassigned base or a small BAR (the MSI-X
/// table's shape) is refused.
fn smoke_aqc_life_bar0_validation() -> TestResult {
    use crate::pci::{aq_bar0_ok, AqFamily};
    let cases = [
        (AqFamily::Atl, false, 0x8000_0000, 0x1_0000, true),
        (AqFamily::Atl, false, 0x8000_0000, 0xF000, false),
        (AqFamily::Atl2, false, 0x8000_0000, 0x1_4000, true),
        (AqFamily::Atl2, false, 0x8000_0000, 0x1_0000, false),
        (AqFamily::Atl2, true, 0x8000_0000, 0x4_0000, false),
        (AqFamily::Atl2, false, 0, 0x4_0000, false),
        (AqFamily::Atl, false, 0x8000_0000, 0x4000, false),
    ];
    for (family, is_io, phys, size, want) in cases {
        if aq_bar0_ok(family, is_io, phys, size) != want {
            return TestResult::Fail("aq_bar0_ok case wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_life_bar0_validation);
