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
