// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel tests for the APU SMU telemetry owner (#1698).
//!
//! Spec-fixture discipline: the fake DMA buffer stands in for the
//! memory the SMU DMAs into, and `MockSmu` scripts the mailbox. The
//! table bytes under test are hand-built from the Linux driver-IF
//! headers (`smu12_driver_if.h`, `smu13_driver_if_v13_0_4.h`) — the
//! same source the decoders were written from — so the fake and the
//! code cannot agree on a wrong constant. The expected mailbox
//! message ids are written out literally (0x0D/0x0E/0x0F for v13,
//! 0x1A/0x1B/0x1C for v12, per `amdgpu_smu_v13` / `amdgpu_smu_v12`)
//! instead of reusing the production constants, so the test checks
//! the ids rather than echoing them.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::amdgpu_smu::{
    parse_metrics, parse_metrics_v12, MockSmu, SmuError, SmuVersion, MP1_C2PMSG_ARG_REL,
    MP1_C2PMSG_MSG_REL, MP1_C2PMSG_RESP_REL, SMU_METRICS_V12_BYTES, SMU_METRICS_V13_0_4_BYTES,
    SMU_RESP_FAIL, SMU_RESP_OK,
};

const MP1_BASE: u32 = 0x16000;
const DMA_ADDR: u64 = 0x0000_1234_5678_9000;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Phoenix (SMU 13.0.4) metrics table, hand-built from `SmuMetrics_t`
/// in `smu13_driver_if_v13_0_4.h`: GFX 2400 MHz, edge 52.35 C,
/// hotspot 61.00 C, APU power 45 W.
fn v13_table() -> [u8; SMU_METRICS_V13_0_4_BYTES] {
    let mut b = [0u8; SMU_METRICS_V13_0_4_BYTES];
    put16(&mut b, 0x00, 2400); // GfxclkFrequency
    put16(&mut b, 0x02, 1000); // SocclkFrequency
    put16(&mut b, 0x08, 2000); // MemclkFrequency
    put16(&mut b, 0x0c, 4250); // GfxActivity 42.5%
    put16(&mut b, 0x10, 1100); // Voltage[0] VDDGFX
    put16(&mut b, 0x12, 950); // Voltage[1] VDD SOC
    put16(&mut b, 0x4e, 4100); // L3Temperature 41.00 C
    put16(&mut b, 0x50, 5235); // GfxTemperature 52.35 C
    put16(&mut b, 0x52, 6100); // SocTemperature 61.00 C
    put16(&mut b, 0x54, 0x0020); // ThrottlerStatus
    put16(&mut b, 0x56, 12000); // CurrentSocketPower mW
    put32(&mut b, 0x5c, 45000); // ApuPower mW
    put16(&mut b, 0x88, 11000); // AverageSocketPower mW
    b
}

/// Renoir (SMU 12.0) metrics table, hand-built from `SmuMetrics_t`
/// in `smu12_driver_if.h`: GFX 1800 MHz, edge 48.75 C, hotspot
/// 55.00 C, APU power 22 W (watts on this generation, not milliwatts).
fn v12_table() -> [u8; SMU_METRICS_V12_BYTES] {
    let mut b = [0u8; SMU_METRICS_V12_BYTES];
    put16(&mut b, 0x22, 1800); // ClockFrequency[CLOCK_GFXCLK]
    put16(&mut b, 0x24, 1750); // AverageGfxclkFrequency
    put16(&mut b, 0x2c, 3800); // AverageGfxActivity 38%
    put16(&mut b, 0x30, 1050); // Voltage[0]
    put16(&mut b, 0x3c, 45000); // FanPwm milli
    put16(&mut b, 0x3e, 25); // CurrentSocketPower [W]
    put16(&mut b, 0x78, 4875); // GfxTemperature 48.75 C
    put16(&mut b, 0x7a, 5500); // SocTemperature 55.00 C
    put16(&mut b, 0x7c, 0x0004); // ThrottlerStatus
    put16(&mut b, 0x84, 22); // ApuPower [W]
    put16(&mut b, 0x86, 0); // dGpuPower [W]
    b
}

/// Fake DMA buffer: plain bytes plus a staged table the fake SMU
/// "DMAs" in when the owner syncs after the transfer. The staged
/// bytes live apart from the buffer bytes, so the zero-fill in
/// `refresh` cannot erase them — exactly like a real DMA landing
/// after the transfer message.
struct FakeBuffer {
    bytes: [u8; APU_METRICS_BUFFER_BYTES],
    addr: u64,
    size: usize,
    staged: [u8; SMU_METRICS_V13_0_4_BYTES],
    staged_len: usize,
}

impl FakeBuffer {
    fn new(addr: u64) -> Self {
        Self {
            bytes: [0; APU_METRICS_BUFFER_BYTES],
            addr,
            size: APU_METRICS_BUFFER_BYTES,
            staged: [0; SMU_METRICS_V13_0_4_BYTES],
            staged_len: 0,
        }
    }

    /// A buffer too small for either generation's metrics struct.
    fn small(addr: u64) -> Self {
        let mut b = Self::new(addr);
        b.size = 64;
        b
    }

    /// Stage the table the fake SMU will DMA in on the next transfer.
    fn stage_dma_table(&mut self, table: &[u8]) {
        self.staged[..table.len()].copy_from_slice(table);
        self.staged_len = table.len();
    }
}

impl MetricsBuffer for FakeBuffer {
    fn dma_addr(&self) -> u64 {
        self.addr
    }
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.size]
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.size]
    }
    fn sync_after_transfer(&mut self) {
        // The DMA landing point: the SMU wrote the staged table into
        // the buffer between the transfer message and the CPU read.
        let n = self.staged_len;
        self.bytes[..n].copy_from_slice(&self.staged[..n]);
        self.staged_len = 0;
    }
    fn len(&self) -> usize {
        self.size
    }
}

/// Stage one successful mailbox message: handshake idle, OK response,
/// zero ARG read-back.
fn stage_ok(smu: &mut MockSmu, mp1_base: u32) {
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;
    smu.stage_read(resp, 1);
    smu.stage_read(resp, SMU_RESP_OK);
    smu.stage_read(arg, 0);
}

/// Stage one rejected mailbox message: handshake idle, FAIL response
/// (the ARG read-back is never reached after a rejection).
fn stage_reject(smu: &mut MockSmu, mp1_base: u32) {
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    smu.stage_read(resp, 1);
    smu.stage_read(resp, SMU_RESP_FAIL);
}

fn apu_metrics_table_id_is_seven() -> TestResult {
    // TABLE_SMU_METRICS is 7 in smu12_driver_if.h and 7 in
    // smu13_driver_if_v13_0_4.h — unlike the discrete 5. The
    // struct sizes are the header layouts, not guesses.
    if APU_METRICS_TABLE != 7 {
        return TestResult::Fail("APU_METRICS_TABLE must be 7 on both APU generations");
    }
    if SMU_METRICS_V12_BYTES != 148 {
        return TestResult::Fail("SMU_METRICS_V12_BYTES must be 148");
    }
    if SMU_METRICS_V13_0_4_BYTES != 160 {
        return TestResult::Fail("SMU_METRICS_V13_0_4_BYTES must be 160");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_metrics_table_id_is_seven
);

fn apu_v13_decode_units() -> TestResult {
    let m = match parse_metrics(&v13_table()) {
        Some(m) => m,
        None => return TestResult::Fail("v13 table did not decode"),
    };
    if m.edge_temperature_milli_c() != 52350 {
        return TestResult::Fail("v13 edge must be 52350 mC (52.35 C centi-C x10)");
    }
    if m.hotspot_temperature_milli_c() != 61000 {
        return TestResult::Fail("v13 hotspot must be 61000 mC (SocTemperature)");
    }
    if m.gfxclk_mhz != 2400 {
        return TestResult::Fail("v13 gfxclk must be 2400 MHz");
    }
    if m.apu_power_mw != 45000 {
        return TestResult::Fail("v13 ApuPower must be 45000 mW");
    }
    if m.gfx_activity_percent() != 42 {
        return TestResult::Fail("v13 activity must be 42%");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/amdgpu/smu_apu_telemetry", apu_v13_decode_units);

fn apu_v12_decode_units() -> TestResult {
    let m = match parse_metrics_v12(&v12_table()) {
        Some(m) => m,
        None => return TestResult::Fail("v12 table did not decode"),
    };
    if m.edge_temperature_milli_c() != 48750 {
        return TestResult::Fail("v12 edge must be 48750 mC (48.75 C centi-C x10)");
    }
    if m.hotspot_temperature_milli_c() != 55000 {
        return TestResult::Fail("v12 hotspot must be 55000 mC (SocTemperature)");
    }
    if m.gfxclk_mhz != 1800 {
        return TestResult::Fail("v12 gfxclk must be 1800 MHz (ClockFrequency[GFXCLK])");
    }
    // The v12 power fields are watts, not milliwatts: 22 W, not 22000.
    if m.apu_power_w != 22 {
        return TestResult::Fail("v12 ApuPower must be 22 W");
    }
    if m.current_socket_power_w != 25 {
        return TestResult::Fail("v12 CurrentSocketPower must be 25 W");
    }
    if m.dgpu_power_w != 0 {
        return TestResult::Fail("v12 dGpuPower must be 0 W");
    }
    if m.gfx_activity_percent() != 38 {
        return TestResult::Fail("v12 activity must be 38%");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/amdgpu/smu_apu_telemetry", apu_v12_decode_units);

fn apu_decode_rejects_short_tables() -> TestResult {
    if parse_metrics_v12(&[0u8; SMU_METRICS_V12_BYTES - 1]).is_some() {
        return TestResult::Fail("v12 decode must reject a 147-byte table");
    }
    if parse_metrics(&[0u8; SMU_METRICS_V13_0_4_BYTES - 1]).is_some() {
        return TestResult::Fail("v13 decode must reject a 159-byte table");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_decode_rejects_short_tables
);

fn apu_publish_programs_dram_addr_high_then_low_v13() -> TestResult {
    let mut smu = MockSmu::new();
    stage_ok(&mut smu, MP1_BASE);
    stage_ok(&mut smu, MP1_BASE);
    let mut owner =
        match ApuTelemetryOwner::new(SmuVersion::V13, MP1_BASE, FakeBuffer::new(DMA_ADDR)) {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("owner construction failed"),
        };
    if owner.publish_dram_addr(&mut smu).is_err() {
        return TestResult::Fail("publish_dram_addr failed");
    }
    if !owner.is_published() {
        return TestResult::Fail("owner must report published after publish_dram_addr");
    }
    if owner.dma_addr() != DMA_ADDR {
        return TestResult::Fail("owner dma_addr must be the buffer address");
    }
    // High then Low, with the address split (Linux
    // smu_v13_0_set_driver_table_location order, as in the discrete
    // owner's upload): (addr >> 32) then (addr & 0xffffffff).
    let resp = MP1_BASE + MP1_C2PMSG_RESP_REL;
    let arg = MP1_BASE + MP1_C2PMSG_ARG_REL;
    let msg = MP1_BASE + MP1_C2PMSG_MSG_REL;
    let expected: [(u32, u32); 6] = [
        (resp, 0),
        // High 32 bits of 0x0000_1234_5678_9000 are 0x0000_1234, not
        // 0x1234_5678 (that is bits 16..47): the split is (addr >> 32)
        // then (addr as u32), as in the discrete owner's upload.
        (arg, 0x0000_1234),
        (msg, 0x0D), // V13 SetDriverDramAddrHigh
        (resp, 0),
        (arg, 0x5678_9000),
        (msg, 0x0E), // V13 SetDriverDramAddrLow
    ];
    if smu.writes.as_slice() != expected.as_slice() {
        return TestResult::Fail("publish must write High then Low with the split address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_publish_programs_dram_addr_high_then_low_v13
);

fn apu_publish_programs_dram_addr_high_then_low_v12() -> TestResult {
    let mut smu = MockSmu::new();
    stage_ok(&mut smu, MP1_BASE);
    stage_ok(&mut smu, MP1_BASE);
    let mut owner =
        match ApuTelemetryOwner::new(SmuVersion::V12, MP1_BASE, FakeBuffer::new(DMA_ADDR)) {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("owner construction failed"),
        };
    if owner.publish_dram_addr(&mut smu).is_err() {
        return TestResult::Fail("publish_dram_addr failed");
    }
    let resp = MP1_BASE + MP1_C2PMSG_RESP_REL;
    let arg = MP1_BASE + MP1_C2PMSG_ARG_REL;
    let msg = MP1_BASE + MP1_C2PMSG_MSG_REL;
    let expected: [(u32, u32); 6] = [
        (resp, 0),
        // High 32 bits of 0x0000_1234_5678_9000 are 0x0000_1234 (see
        // the v13 test: 0x1234_5678 would be bits 16..47, not the
        // upper half).
        (arg, 0x0000_1234),
        (msg, 0x1A), // V12 SetDriverDramAddrHigh
        (resp, 0),
        (arg, 0x5678_9000),
        (msg, 0x1B), // V12 SetDriverDramAddrLow
    ];
    if smu.writes.as_slice() != expected.as_slice() {
        return TestResult::Fail("v12 publish must write High (0x1A) then Low (0x1B)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_publish_programs_dram_addr_high_then_low_v12
);

fn apu_refresh_v13_end_to_end() -> TestResult {
    let mut smu = MockSmu::new();
    stage_ok(&mut smu, MP1_BASE);
    stage_ok(&mut smu, MP1_BASE);
    let mut buf = FakeBuffer::new(DMA_ADDR);
    buf.stage_dma_table(&v13_table());
    let mut owner = match ApuTelemetryOwner::new(SmuVersion::V13, MP1_BASE, buf) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("owner construction failed"),
    };
    if owner.publish_dram_addr(&mut smu).is_err() {
        return TestResult::Fail("publish_dram_addr failed");
    }
    stage_ok(&mut smu, MP1_BASE);
    let metrics = match owner.refresh(&mut smu) {
        Ok(m) => m,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("refresh failed");
        }
    };
    if metrics.edge_temperature_milli_c() != 52350 {
        return TestResult::Fail("refresh must decode edge 52350 mC from the DMA table");
    }
    if metrics.hotspot_temperature_milli_c() != 61000 {
        return TestResult::Fail("refresh must decode hotspot 61000 mC from the DMA table");
    }
    // The transfer itself: ARG = TABLE_SMU_METRICS (7), MSG = v13
    // TransferTableSmu2Dram (0x0F), after the six publish writes.
    let arg = MP1_BASE + MP1_C2PMSG_ARG_REL;
    let msg = MP1_BASE + MP1_C2PMSG_MSG_REL;
    if smu.writes.len() != 9 {
        return TestResult::Fail("expected 6 publish + 3 transfer writes");
    }
    if smu.writes[7] != (arg, APU_METRICS_TABLE) {
        return TestResult::Fail("transfer ARG must be TABLE_SMU_METRICS (7)");
    }
    if smu.writes[8] != (msg, 0x0F) {
        return TestResult::Fail("transfer MSG must be v13 TransferTableSmu2Dram (0x0F)");
    }
    if owner.samples() != 1 {
        return TestResult::Fail("one successful refresh must record one sample");
    }
    if owner.error().is_some() {
        return TestResult::Fail("a successful refresh must clear the error");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_refresh_v13_end_to_end
);

fn apu_refresh_v12_end_to_end() -> TestResult {
    let mut smu = MockSmu::new();
    stage_ok(&mut smu, MP1_BASE);
    stage_ok(&mut smu, MP1_BASE);
    let mut buf = FakeBuffer::new(DMA_ADDR);
    buf.stage_dma_table(&v12_table());
    let mut owner = match ApuTelemetryOwner::new(SmuVersion::V12, MP1_BASE, buf) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("owner construction failed"),
    };
    if owner.publish_dram_addr(&mut smu).is_err() {
        return TestResult::Fail("publish_dram_addr failed");
    }
    stage_ok(&mut smu, MP1_BASE);
    let metrics = match owner.refresh(&mut smu) {
        Ok(m) => m,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("refresh failed");
        }
    };
    if metrics.edge_temperature_milli_c() != 48750 {
        return TestResult::Fail("v12 refresh must decode edge 48750 mC from the DMA table");
    }
    if metrics.layout() != MetricsLayout::V12 {
        return TestResult::Fail("v12 refresh must report the v12 generation");
    }
    let arg = MP1_BASE + MP1_C2PMSG_ARG_REL;
    let msg = MP1_BASE + MP1_C2PMSG_MSG_REL;
    if smu.writes[7] != (arg, APU_METRICS_TABLE) {
        return TestResult::Fail("v12 transfer ARG must be TABLE_SMU_METRICS (7)");
    }
    if smu.writes[8] != (msg, 0x1C) {
        return TestResult::Fail("transfer MSG must be v12 TransferTableSmu2Dram (0x1C)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_refresh_v12_end_to_end
);

fn apu_refresh_before_publish_fails_without_mailbox_traffic() -> TestResult {
    let mut smu = MockSmu::new();
    let mut owner =
        match ApuTelemetryOwner::new(SmuVersion::V13, MP1_BASE, FakeBuffer::new(DMA_ADDR)) {
            Ok(o) => o,
            Err(_) => return TestResult::Fail("owner construction failed"),
        };
    match owner.refresh(&mut smu) {
        Err(ApuError::NotPublished) => {}
        _ => return TestResult::Fail("refresh before publish must fail NotPublished"),
    }
    if !smu.writes.is_empty() {
        return TestResult::Fail("an unpublished refresh must not touch the mailbox");
    }
    if owner.last().is_some() {
        return TestResult::Fail("an unpublished refresh must not produce a sample");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_refresh_before_publish_fails_without_mailbox_traffic
);

fn apu_unwritten_table_reads_as_zeros() -> TestResult {
    let mut smu = MockSmu::new();
    stage_ok(&mut smu, MP1_BASE);
    stage_ok(&mut smu, MP1_BASE);
    // Poison the staging area: if refresh did not zero it first, the
    // stale bytes would decode as a bogus sample.
    let mut buf = FakeBuffer::new(DMA_ADDR);
    buf.as_mut_slice().fill(0xAA);
    let mut owner = match ApuTelemetryOwner::new(SmuVersion::V13, MP1_BASE, buf) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("owner construction failed"),
    };
    if owner.publish_dram_addr(&mut smu).is_err() {
        return TestResult::Fail("publish_dram_addr failed");
    }
    stage_ok(&mut smu, MP1_BASE);
    let metrics = match owner.refresh(&mut smu) {
        Ok(m) => m,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("refresh failed");
        }
    };
    if metrics.edge_temperature_milli_c() != 0 || metrics.hotspot_temperature_milli_c() != 0 {
        return TestResult::Fail("an unwritten table must decode as zeros, not stale bytes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_unwritten_table_reads_as_zeros
);

fn apu_rejected_refresh_retains_last_sample() -> TestResult {
    let mut smu = MockSmu::new();
    stage_ok(&mut smu, MP1_BASE);
    stage_ok(&mut smu, MP1_BASE);
    let mut buf = FakeBuffer::new(DMA_ADDR);
    buf.stage_dma_table(&v13_table());
    let mut owner = match ApuTelemetryOwner::new(SmuVersion::V13, MP1_BASE, buf) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("owner construction failed"),
    };
    if owner.publish_dram_addr(&mut smu).is_err() {
        return TestResult::Fail("publish_dram_addr failed");
    }
    stage_ok(&mut smu, MP1_BASE);
    if owner.refresh(&mut smu).is_err() {
        return TestResult::Fail("first refresh must succeed");
    }
    // The SMU now rejects the transfer.
    stage_reject(&mut smu, MP1_BASE);
    match owner.refresh(&mut smu) {
        Err(ApuError::Smu(SmuError::Rejected(0xFF))) => {}
        _ => return TestResult::Fail("rejected refresh must surface SmuError::Rejected"),
    }
    let last = match owner.last() {
        Some(m) => m,
        None => return TestResult::Fail("rejection must retain the last sample"),
    };
    if last.edge_temperature_milli_c() != 52350 {
        return TestResult::Fail("retained sample must still be 52350 mC");
    }
    if owner.samples() != 1 {
        return TestResult::Fail("a rejected refresh must not bump the sample count");
    }
    if owner.error().is_none() {
        return TestResult::Fail("a rejected refresh must record its error");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_rejected_refresh_retains_last_sample
);

fn apu_owner_rejects_undersized_buffer() -> TestResult {
    match ApuTelemetryOwner::new(SmuVersion::V13, MP1_BASE, FakeBuffer::small(DMA_ADDR)) {
        Err(ApuError::BufferTooSmall) => TestResult::Pass,
        _ => TestResult::Fail("a 64-byte buffer must fail BufferTooSmall"),
    }
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_owner_rejects_undersized_buffer
);

fn apu_update_fold_retains_across_rejection() -> TestResult {
    let sample = match parse_metrics(&v13_table()) {
        Some(m) => ApuMetrics::V13(m),
        None => return TestResult::Fail("fixture table did not decode"),
    };
    let rejected = ApuError::Smu(SmuError::Rejected(0xFF));
    // A failure before any success: no reading, error recorded.
    let s0 = update(None, Err(ApuError::NotPublished), 10);
    if s0.metrics.is_some() || s0.error.is_none() || s0.reads != 1 {
        return TestResult::Fail("failed first read must publish no reading");
    }
    // Success: reading recorded with its time, error cleared.
    let s1 = update(Some(s0), Ok(sample), 20);
    if s1.metrics != Some((20, sample)) || s1.error.is_some() || s1.reads != 2 {
        return TestResult::Fail("successful read must publish the reading");
    }
    // Rejection: reading and its time retained, error recorded.
    let s2 = update(Some(s1), Err(rejected), 30);
    if s2.metrics != Some((20, sample)) || s2.error != Some(rejected) || s2.reads != 3 {
        return TestResult::Fail("rejection must retain the reading");
    }
    // Next success: error cleared, reading replaced.
    let s3 = update(Some(s2), Ok(sample), 40);
    if s3.metrics != Some((40, sample)) || s3.error.is_some() || s3.reads != 4 {
        return TestResult::Fail("a later success must clear the error");
    }
    // The edge accessor reports the reading only while it is current; an
    // empty snapshot reports nothing rather than a fabricated zero.
    if s3.edge_milli(40, 0) != Some(52350) || s3.edge_milli(44, 4) != Some(52350) {
        return TestResult::Fail("snapshot edge must be 52350 mC");
    }
    if s3.edge_milli(45, 4).is_some() || s3.edge_milli(39, u64::MAX).is_some() {
        return TestResult::Fail("a reading outside its age bound must not be reported");
    }
    if s0.edge_milli(10, u64::MAX).is_some() {
        return TestResult::Fail("an empty snapshot must report no edge temperature");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_update_fold_retains_across_rejection
);

/// Run `test` against a scratch published snapshot, then restore the one
/// that was there.
fn with_published<T>(test: impl FnOnce() -> T) -> T {
    let saved = *SNAPSHOT.lock();
    *SNAPSHOT.lock() = None;
    let result = test();
    *SNAPSHOT.lock() = saved;
    result
}

/// A published v13 owner and its mailbox, with the publish traffic done.
fn published_owner() -> Option<(ApuTelemetryOwner<FakeBuffer>, MockSmu)> {
    let mut smu = MockSmu::new();
    stage_ok(&mut smu, MP1_BASE);
    stage_ok(&mut smu, MP1_BASE);
    let mut owner =
        ApuTelemetryOwner::new(SmuVersion::V13, MP1_BASE, FakeBuffer::new(DMA_ADDR)).ok()?;
    crate::amdgpu_apu_platform::publish(&mut owner, &mut smu).ok()?;
    Some((owner, smu))
}

/// Nothing asks the SMU for metrics until a reader does: a read then
/// transfers a fresh table, and readers inside
/// `smu_cmn_get_metrics_table`'s 1 ms window share it.
fn apu_metrics_are_read_on_demand_through_the_cache() -> TestResult {
    let Some((mut owner, mut smu)) = published_owner() else {
        return TestResult::Fail("owner publish failed");
    };
    if !owner.is_published() {
        return TestResult::Fail("attach must publish the DRAM address");
    }
    // Two publish messages, three register writes each, and nothing more
    // however long the owner sits unread.
    let transfers = |smu: &MockSmu| (smu.writes.len() - 6) / 3;
    if smu.writes.len() != 6 || owner.samples() != 0 || owner.last().is_some() {
        return TestResult::Fail("metrics traffic without a reader");
    }
    let start = 31_000_000_000;
    owner.buffer.stage_dma_table(&v13_table());
    stage_ok(&mut smu, MP1_BASE);
    match owner.metrics(&mut smu, start) {
        Ok(m) if m.edge_temperature_milli_c() == 52350 => {}
        _ => return TestResult::Fail("a read must fetch and decode a fresh table"),
    }
    if transfers(&smu) != 1 {
        return TestResult::Fail("one read must be one table transfer");
    }
    // The SMU's table moves on; readers inside the window get the cached
    // one. No response is staged: a mailbox access here would not decode.
    let mut hotter = v13_table();
    put16(&mut hotter, 0x50, 6000); // GfxTemperature 60.00 C
    owner.buffer.stage_dma_table(&hotter);
    for age in [0, 1, METRICS_CACHE_NS / 2, METRICS_CACHE_NS] {
        match owner.metrics(&mut smu, start + age) {
            Ok(m) if m.edge_temperature_milli_c() == 52350 => {}
            _ => return TestResult::Fail("read inside the cache window"),
        }
    }
    if transfers(&smu) != 1 || owner.samples() != 1 {
        return TestResult::Fail("cached read reached the SMU");
    }
    // The first reader past the window transfers a fresh table, once.
    stage_ok(&mut smu, MP1_BASE);
    let fresh = owner.metrics(&mut smu, start + METRICS_CACHE_NS + 1);
    let again = owner.metrics(&mut smu, start + METRICS_CACHE_NS + 2);
    if fresh.map(|m| m.edge_temperature_milli_c()) != Ok(60000)
        || again != fresh
        || transfers(&smu) != 2
    {
        return TestResult::Fail("stale table served or fetched twice");
    }
    // A clean rejection is that read's error; the next reader asks again.
    stage_reject(&mut smu, MP1_BASE);
    let later = start + 1_000_000_000;
    if !matches!(
        owner.metrics(&mut smu, later),
        Err(ApuError::Smu(SmuError::Rejected(_)))
    ) {
        return TestResult::Fail("rejected transfer must be the read's error");
    }
    owner.buffer.stage_dma_table(&v13_table());
    stage_ok(&mut smu, MP1_BASE);
    if owner
        .metrics(&mut smu, later + 1)
        .map(|m| m.edge_temperature_milli_c())
        != Ok(52350)
    {
        return TestResult::Fail("owner not reusable after a rejection");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_metrics_are_read_on_demand_through_the_cache
);

/// The read seam, end to end on a synthetic Phoenix APU: publish the
/// owner's buffer through the scripted mailbox, read as a hwmon reader
/// does, and see the reading reach the published snapshot and the power
/// service's provider arm — which itself never asks the SMU.
fn apu_read_publishes_snapshot_and_gpu_temp() -> TestResult {
    with_published(|| {
        let Some((mut owner, mut smu)) = published_owner() else {
            return TestResult::Fail("owner publish failed");
        };
        // Before any reader: nothing published, nothing to report.
        if snapshot().is_some()
            || crate::amdgpu_smu_temp::gpu_temp_mc_from(None, None, snapshot(), 0).is_some()
        {
            return TestResult::Fail("a reading exists before any reader asked");
        }
        let at = 40_000_000_000;
        owner.buffer.stage_dma_table(&v13_table());
        stage_ok(&mut smu, MP1_BASE);
        if read(&mut owner, &mut smu, at).map(|m| m.edge_temperature_milli_c()) != Ok(52350) {
            return TestResult::Fail("read must return edge 52350 mC");
        }
        let snap = match snapshot() {
            Some(s) => s,
            None => return TestResult::Fail("a read must publish a snapshot"),
        };
        if snap.reads != 1 || snap.error.is_some() || snap.metrics.map(|(t, _)| t) != Some(at) {
            return TestResult::Fail("published reading must carry its time");
        }
        // The provider's APU arm reports that reading while it is current
        // and sends nothing: the mailbox saw publish + one transfer.
        let writes = smu.writes.len();
        let max_age = crate::amdgpu_smu_temp::MAX_AGE_NS;
        if crate::amdgpu_smu_temp::gpu_temp_mc_from(None, None, snapshot(), at + max_age)
            != Some(52350)
        {
            return TestResult::Fail("gpu_temp_mc must be 52350 mC on the synthetic APU");
        }
        if crate::amdgpu_smu_temp::gpu_temp_mc_from(None, None, snapshot(), at + max_age + 1)
            .is_some()
        {
            return TestResult::Fail("an aged reading must read unknown, not stale");
        }
        if smu.writes.len() != writes || writes != 9 {
            return TestResult::Fail("the provider must not reach the mailbox");
        }
        // A timed-out transfer is that read's error, not a bricked
        // owner: the APU has no recovery path, so the next read
        // retries the transfer. The mailbox is idle, takes the
        // transfer and never answers it.
        smu.stage_read(MP1_BASE + MP1_C2PMSG_RESP_REL, 1);
        let failed = read(&mut owner, &mut smu, at + 1_000_000_000);
        if failed != Err(ApuError::Smu(SmuError::ResponseTimeout)) {
            return TestResult::Fail("unanswered transfer must time out");
        }
        // A later reader asks again: an SMU that answers now is
        // heard, its staged reply is consumed, and the snapshot
        // clears the error and carries the new reading.
        owner.buffer.stage_dma_table(&v13_table());
        stage_ok(&mut smu, MP1_BASE);
        if read(&mut owner, &mut smu, at + 2_000_000_000).map(|m| m.edge_temperature_milli_c())
            != Ok(52350)
            || !smu.reads.is_empty()
        {
            return TestResult::Fail("a timed-out owner must retry the next read");
        }
        let snap = snapshot().unwrap();
        if snap.reads != 3
            || snap.error.is_some()
            || snap.metrics.map(|(t, _)| t) != Some(at + 2_000_000_000)
        {
            return TestResult::Fail("a retried read must clear the error and publish");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_read_publishes_snapshot_and_gpu_temp
);

/// Only errors no later read can fix are terminal: a timeout, a
/// truncated table or a clean rejection must all retry on the next
/// read, since the APU owner has no recovery path.
fn apu_terminal_errors_are_only_unfixable_ones() -> TestResult {
    // Terminal: caller-ordering and configuration faults.
    if !ApuError::NotPublished.is_terminal() || !ApuError::Smu(SmuError::NoMp1Base).is_terminal() {
        return TestResult::Fail("unfixable errors must stay terminal");
    }
    // Non-terminal: every failure the SMU itself may recover from.
    for error in [
        ApuError::Smu(SmuError::Rejected(0xfc)),
        ApuError::Smu(SmuError::HandshakeTimeout),
        ApuError::Smu(SmuError::ResponseTimeout),
        ApuError::DecodeFailed,
        ApuError::BufferTooSmall,
    ] {
        if error.is_terminal() {
            return TestResult::Fail("a recoverable failure must not be terminal");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_terminal_errors_are_only_unfixable_ones
);

fn run<T>(f: impl core::future::Future<Output = T>) -> T {
    narf_scheduler::block_on_spin(f)
}

/// A one-page buffer whose "DMA" lands the next staged table at
/// `sync_after_transfer`, for any layout size.
struct PageBuffer {
    bytes: alloc::vec::Vec<u8>,
    staged: alloc::vec::Vec<u8>,
}
impl MetricsBuffer for PageBuffer {
    fn dma_addr(&self) -> u64 {
        DMA_ADDR
    }
    fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
    fn sync_after_transfer(&mut self) {
        let n = self.staged.len();
        self.bytes[..n].copy_from_slice(&self.staged);
    }
    fn len(&self) -> usize {
        self.bytes.len()
    }
}

/// A coordinator's PMFW mailbox: records the messages, holds the address
/// of its lifetime, and can refuse.
#[derive(Default)]
struct Coordinator {
    table: Option<u64>,
    log: alloc::vec::Vec<&'static str>,
    refuse: Option<ApuError>,
    pmfw: Option<u32>,
}
impl TableMailbox for Coordinator {
    fn driver_table(&self) -> Option<u64> {
        self.table
    }
    async fn set_driver_table(&mut self, addr: u64) -> Result<(), ApuError> {
        self.log.push("dram addr high");
        self.log.push("dram addr low");
        self.table = Some(addr);
        Ok(())
    }
    async fn transfer_metrics(&mut self) -> Result<(), ApuError> {
        if let Some(error) = self.refuse {
            return Err(error);
        }
        self.log.push("transfer metrics");
        Ok(())
    }
    fn pmfw_version(&self) -> Option<u32> {
        self.pmfw
    }
    async fn transfer_dpm_clocks(&mut self) -> Result<(), ApuError> {
        if let Some(error) = self.refuse {
            return Err(error);
        }
        self.log.push("transfer dpm clocks");
        Ok(())
    }
    async fn dpm(&mut self, _msg: DpmMsg, _arg: u32) -> Result<u32, ApuError> {
        self.log.push("dpm message");
        Ok(0)
    }
}

/// `smu_smc_hw_setup` publishes the driver table once per PMFW lifetime and
/// `smu_cmn_get_metrics_table` transfers through the same `smu_context`:
/// through a coordinator, the first read publishes then transfers, a read
/// inside 1 ms is cached, a later read only transfers, and a rebuilt
/// coordinator (no address) is published again. A coordinator refusal is
/// not terminal, and a missing coordinator is `Unavailable`.
fn apu_telemetry_through_coordinator_mailbox() -> TestResult {
    let mut table = alloc::vec![0u8; layouts::V14_0_0_BYTES];
    table[0x60..0x62].copy_from_slice(&5500u16.to_le_bytes());
    table[0x72..0x74].copy_from_slice(&33u16.to_le_bytes());
    let buffer = PageBuffer {
        bytes: alloc::vec![0; APU_METRICS_BUFFER_BYTES],
        staged: table,
    };
    let Ok(mut owner) = ApuTelemetryOwner::for_coordinator(MetricsLayout::V14_0_0, buffer) else {
        return TestResult::Fail("coordinator owner refused");
    };
    let mut smu = Coordinator {
        pmfw: Some(0x5d_5000),
        ..Default::default()
    };
    let Ok(ApuMetrics::Table(MetricsLayout::V14_0_0, m)) = run(owner.metrics_with(&mut smu, 0))
    else {
        return TestResult::Fail("first coordinator read");
    };
    if m.gfx_activity_percent != 33
        || m.edge_temperature_milli_c() != 55_000
        || smu.log != ["dram addr high", "dram addr low", "transfer metrics"]
    {
        return TestResult::Fail("publish-then-transfer order or decode");
    }
    if run(owner.metrics_with(&mut smu, METRICS_CACHE_NS)).is_err() || smu.log.len() != 3 {
        return TestResult::Fail("a read inside 1 ms reached the PMFW");
    }
    if run(owner.metrics_with(&mut smu, METRICS_CACHE_NS + 1)).is_err()
        || smu.log[3..] != ["transfer metrics"]
    {
        return TestResult::Fail("a later read re-published or skipped the transfer");
    }
    let mut rebuilt = Coordinator {
        refuse: Some(ApuError::Smu(SmuError::Rejected(SMU_RESP_FAIL))),
        ..Default::default()
    };
    if run(owner.metrics_with(&mut rebuilt, 10 * METRICS_CACHE_NS)).is_ok()
        || rebuilt.log != ["dram addr high", "dram addr low"]
        || owner.last().is_none()
    {
        return TestResult::Fail("a rebuilt coordinator was not re-published");
    }
    rebuilt.refuse = None;
    if run(owner.metrics_with(&mut rebuilt, 20 * METRICS_CACHE_NS)).is_err() {
        return TestResult::Fail("a refusal was terminal");
    }
    if run(read_with(
        &mut owner,
        None::<&mut Coordinator>,
        30 * METRICS_CACHE_NS,
    )) != Err(ApuError::Unavailable)
        || owner.refresh(&mut MockSmu::new()) != Err(ApuError::Unavailable)
    {
        return TestResult::Fail("no coordinator, or a register read on a coordinator owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_telemetry_through_coordinator_mailbox
);

/// `set_default_dpm_table` on the register route: one
/// `TransferTableSmu2Dram(TABLE_DPMCLOCKS)` through the published buffer,
/// decoded for the owner's generation and kept; never before publication.
fn apu_dpm_clocks_through_registers_once() -> TestResult {
    let mut table = alloc::vec![0u8; 328];
    table[128..132].copy_from_slice(&1600u32.to_le_bytes());
    let buffer = PageBuffer {
        bytes: alloc::vec![0; APU_METRICS_BUFFER_BYTES],
        staged: table,
    };
    let Ok(mut owner) = ApuTelemetryOwner::new(SmuVersion::V12, MP1_BASE, buffer) else {
        return TestResult::Fail("owner construction failed");
    };
    let mut smu = MockSmu::new();
    if owner.dpm_clocks(&mut smu) != Err(ApuError::NotPublished) || !smu.writes.is_empty() {
        return TestResult::Fail("clocks table transferred before publication");
    }
    stage_ok(&mut smu, MP1_BASE);
    stage_ok(&mut smu, MP1_BASE);
    if owner.publish_dram_addr(&mut smu).is_err() {
        return TestResult::Fail("publish_dram_addr failed");
    }
    stage_ok(&mut smu, MP1_BASE);
    let Ok(clocks) = owner.dpm_clocks(&mut smu) else {
        return TestResult::Fail("clocks table transfer failed");
    };
    let arg = MP1_BASE + MP1_C2PMSG_ARG_REL;
    let msg = MP1_BASE + MP1_C2PMSG_MSG_REL;
    if clocks.fclk.get(0) != Some(1600)
        || clocks.mclk.get(0) != Some(1600)
        || smu.writes[7] != (arg, 4)
        || smu.writes[8] != (msg, 0x1C)
    {
        return TestResult::Fail("TABLE_DPMCLOCKS transfer or Renoir decode");
    }
    let writes = smu.writes.len();
    if owner.dpm_clocks(&mut smu) != Ok(clocks) || smu.writes.len() != writes {
        return TestResult::Fail("clocks table transferred twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_dpm_clocks_through_registers_once
);

/// Through a coordinator the clocks table is transferred once per PMFW
/// lifetime: a rebuilt coordinator (no driver table) is published and
/// asked again, and a refused transfer caches nothing.
fn apu_dpm_clocks_once_per_coordinator_lifetime() -> TestResult {
    let mut table = alloc::vec![0u8; 404];
    table[224..228].copy_from_slice(&1600u32.to_le_bytes());
    table[390] = 1;
    let buffer = PageBuffer {
        bytes: alloc::vec![0; APU_METRICS_BUFFER_BYTES],
        staged: table,
    };
    let Ok(mut owner) = ApuTelemetryOwner::for_coordinator(MetricsLayout::V14_0_0, buffer) else {
        return TestResult::Fail("coordinator owner refused");
    };
    let mut smu = Coordinator::default();
    let Ok(first) = run(owner.dpm_clocks_with(&mut smu)) else {
        return TestResult::Fail("first clocks table");
    };
    let published = ["dram addr high", "dram addr low", "transfer dpm clocks"];
    if first.fclk.last() != Some(1600) || smu.log != published {
        return TestResult::Fail("publish-then-transfer or 14.0.0 decode");
    }
    if run(owner.dpm_clocks_with(&mut smu)) != Ok(first) || smu.log.len() != 3 {
        return TestResult::Fail("transferred twice in one lifetime");
    }
    let mut rebuilt = Coordinator {
        refuse: Some(ApuError::Smu(SmuError::Rejected(SMU_RESP_FAIL))),
        ..Default::default()
    };
    if run(owner.dpm_clocks_with(&mut rebuilt)).is_ok()
        || rebuilt.log != ["dram addr high", "dram addr low"]
    {
        return TestResult::Fail("a refused transfer succeeded");
    }
    rebuilt.refuse = None;
    if run(owner.dpm_clocks_with(&mut rebuilt)) != Ok(first)
        || rebuilt.log[2..] != ["transfer dpm clocks"]
    {
        return TestResult::Fail("a new lifetime kept the old table");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/smu_apu_telemetry",
    apu_dpm_clocks_once_per_coordinator_lifetime
);
