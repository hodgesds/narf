// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.

use super::*;
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};
include!("golden.rs");
struct Model {
    rf: [[u32; 512]; 2],
    lock_after: u8,
    lock_reads: u8,
    busy: u16,
    busy_left: u16,
    hash: u64,
    count: u32,
    operations: usize,
    fail: Option<usize>,
    delays: usize,
    pending: Option<usize>,
    now: u64,
    denied: bool,
    ignore: bool,
}
impl Model {
    fn new(seed: u8, lock: u8, busy: u16) -> Self {
        Self {
            rf: [[(u32::from(seed) * 0x010101) & RFREG_MASK; 512]; 2],
            lock_after: lock,
            lock_reads: 0,
            busy,
            busy_left: 0,
            hash: 14695981039346656037,
            count: 0,
            operations: 0,
            fail: None,
            delays: 0,
            pending: None,
            now: 0,
            denied: false,
            ignore: false,
        }
    }
    fn slot(a: u32) -> usize {
        ((a & 255) | if a & 0x10000 != 0 { 256 } else { 0 }) as usize
    }
    fn access(&mut self) -> Result<(), rfk::Error> {
        let n = self.operations;
        self.operations += 1;
        if self.fail == Some(n) {
            Err(rfk::Error::Register(power::Error::Access))
        } else {
            Ok(())
        }
    }
    fn record(&mut self, words: &[u32]) {
        self.count += 1;
        for w in words {
            for b in w.to_le_bytes() {
                self.hash ^= u64::from(b);
                self.hash = self.hash.wrapping_mul(1099511628211);
            }
        }
    }
}
impl power::Io for Model {
    fn read8(&mut self, _: u32) -> Result<u8, power::Error> {
        Err(power::Error::Access)
    }
    fn read16(&mut self, _: u32) -> Result<u16, power::Error> {
        Err(power::Error::Access)
    }
    fn read32(&mut self, _: u32) -> Result<u32, power::Error> {
        Err(power::Error::Access)
    }
    fn write8(&mut self, _: u32, _: u8) -> Result<(), power::Error> {
        Err(power::Error::Access)
    }
    fn write16(&mut self, _: u32, _: u16) -> Result<(), power::Error> {
        Err(power::Error::Access)
    }
    fn write32(&mut self, _: u32, _: u32) -> Result<(), power::Error> {
        Err(power::Error::Access)
    }
    fn now_us(&self) -> u64 {
        self.now
    }
    async fn delay_us(&mut self, u: u64) {
        let n = self.delays;
        self.delays += 1;
        if self.pending == Some(n) {
            core::future::pending::<()>().await;
        }
        self.now += u;
        self.record(&[8, u as u32]);
    }
    async fn read_ecv(&mut self) -> Result<Option<u8>, power::Error> {
        Err(power::Error::Unsupported)
    }
}
impl Interface for Model {
    fn admit(&mut self) -> Result<(), rfk::Error> {
        if self.denied {
            Err(rfk::Error::Policy)
        } else {
            Ok(())
        }
    }
    async fn rf_read(&mut self, p: u8, a: u32, m: u32) -> Result<u32, rfk::Error> {
        self.access()?;
        let mut v = self.rf[p as usize][Self::slot(a)];
        if a == RR_SYNFB && m == RR_SYNFB_LK {
            self.lock_reads += 1;
            v = (v & !m)
                | if self.lock_reads > self.lock_after {
                    m
                } else {
                    0
                };
        }
        if a == RR_LPF && m == RR_LPF_BUSY {
            v = (v & !m) | if self.busy_left != 0 { m } else { 0 };
            self.busy_left = self.busy_left.saturating_sub(1);
        }
        v = (v & m) >> m.trailing_zeros();
        self.record(&[32, u32::from(p), a, m, v]);
        Ok(v)
    }
    async fn rf_write(&mut self, p: u8, a: u32, m: u32, v: u32) -> Result<(), rfk::Error> {
        self.access()?;
        if !self.ignore {
            let old = &mut self.rf[p as usize][Self::slot(a)];
            *old = (*old & !m) | ((v << m.trailing_zeros()) & m);
        }
        if p == 0 && a == RR_CFGCH {
            self.busy_left = self.busy;
        }
        self.record(&[16, u32::from(p), a, m, v]);
        Ok(())
    }
    async fn begin(&mut self, _: rfk::Kind) -> Result<(), rfk::Error> {
        Err(rfk::Error::Policy)
    }
    async fn end(&mut self, _: rfk::Kind) -> Result<(), rfk::Error> {
        Err(rfk::Error::Policy)
    }
    async fn pause(&mut self) -> Result<u32, rfk::Error> {
        Err(rfk::Error::Policy)
    }
    async fn resume(&mut self, _: u32) -> Result<(), rfk::Error> {
        Err(rfk::Error::Policy)
    }
}
fn ready<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}
fn smoke_rtw89_b_channel1_rf_synth_matches_frozen_references() -> TestResult {
    for &(seed, lock, busy, count, hash) in CASES {
        let mut io = Model::new(seed, lock, u16::from(busy));
        let mut owner = Channel::default();
        // SAFETY: explicit inert qualification and owned RF words; no native caller.
        let result = ready(unsafe { owner.prepare(&mut io) });
        if result != Some(Ok(()))
            || owner.state() != State::SynthConfigured
            || io.count != count
            || io.hash != hash
        {
            return TestResult::Fail("B channel1 RF synth/LCK differs from the frozen reference");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_channel1_rf_synth_matches_frozen_references
);
fn smoke_rtw89_b_rf_synth_fail_cancel_and_lock_deadline_are_terminal() -> TestResult {
    let mut baseline = Model::new(0x5a, 3, 2);
    let mut owner = Channel::default();
    // SAFETY: baseline complete owned inert RF model only.
    if ready(unsafe { owner.prepare(&mut baseline) }) != Some(Ok(())) {
        return TestResult::Fail("RF synth baseline");
    }
    for failed in 0..baseline.operations {
        let mut io = Model::new(0x5a, 3, 2);
        io.fail = Some(failed);
        let mut owner = Channel::default();
        // SAFETY: injected current bus error must retain one failed attempt.
        if !matches!(ready(unsafe { owner.prepare(&mut io) }), Some(Err(_)))
            || owner.state() != State::Preparing
        {
            return TestResult::Fail("partial RF channel was published");
        }
        let n = io.operations;
        // SAFETY: failed owner must reject before a new synth transaction.
        if ready(unsafe { owner.prepare(&mut io) }) != Some(Err(Error::Terminal))
            || io.operations != n
        {
            return TestResult::Fail("RF synth failure replayed");
        }
    }
    for pending in 0..baseline.delays {
        let mut io = Model::new(0x5a, 3, 2);
        io.pending = Some(pending);
        let mut owner = Channel::default();
        // SAFETY: dropping each actual wait must not create synth readiness.
        if ready(unsafe { owner.prepare(&mut io) }).is_some() || owner.state() != State::Preparing {
            return TestResult::Fail("cancelled synth owner ready");
        }
    }
    for variant in 0..4 {
        let mut io = Model::new(0, 0, 0);
        let mut owner = Channel::default();
        match variant {
            0 => io.lock_after = 255,
            1 => io.busy = 2000,
            2 => io.ignore = true,
            _ => io.denied = true,
        }
        // SAFETY: failed actual lock/LPF/readback or admission cannot qualify channel.
        if !matches!(ready(unsafe { owner.prepare(&mut io) }), Some(Err(_)))
            || owner.state() != State::Preparing
        {
            return TestResult::Fail("unlocked/ignored/denied synth returned readiness");
        }
        if variant == 1 && io.now != 1000 {
            return TestResult::Fail("RF LPF deadline not bounded to source budget");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_rf_synth_fail_cancel_and_lock_deadline_are_terminal
);
/// Linux rtw8852b_rfk.c `_ctrl_ch`/`_ch_setting`: FIELD_PREP(RR_CFGCH_CH,
/// central_ch) on A/B DAV then A/B DDV words, 2.4GHz band bits clear.
fn smoke_rtw89_b_rf_synth_tunes_and_reads_back_each_actual_primary() -> TestResult {
    use narf_wireless::association::channel::Band;
    let Some(&(seed, lock, busy, count, hash)) = CASES.first() else {
        return TestResult::Fail("RF frozen reference cases");
    };
    for primary in 1..=13u8 {
        let Some(profile) = Profile::new(Band::Ghz2, primary) else {
            return TestResult::Fail("typed2.4GHz primary refused");
        };
        let mut io = Model::new(seed, lock, u16::from(busy));
        let mut owner = Channel::default();
        // SAFETY: inert exclusively owned RF words; no native caller or grant.
        let result = ready(unsafe { owner.prepare_for_channel(&mut io, profile) });
        if result != Some(Ok(())) || owner.state() != State::SynthConfigured {
            return TestResult::Fail("noninitial primary RF synth/readback failed");
        }
        if io.count != count || (primary == 1) != (io.hash == hash) {
            return TestResult::Fail("RF synth stream is not the source order for this primary");
        }
        for p in 0..2 {
            for a in [RR_CFGCH, RR_CFGCH_V1] {
                let word = io.rf[p][Model::slot(a)];
                if word & RR_CFGCH_CH != u32::from(primary)
                    || word & (RR_CFGCH_BAND0 | RR_CFGCH_BAND1) != 0
                {
                    return TestResult::Fail("RF channel word lost the actual 2.4GHz primary");
                }
            }
        }
        let mut io = Model::new(seed, lock, u16::from(busy));
        io.ignore = true;
        let mut owner = Channel::default();
        // SAFETY: inert model that drops writes; readback must refuse readiness.
        if ready(unsafe { owner.prepare_for_channel(&mut io, profile) }).is_none_or(|r| r.is_ok())
            || owner.state() == State::SynthConfigured
        {
            return TestResult::Fail("ignored RF primary programming became ready");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_rf_synth_tunes_and_reads_back_each_actual_primary
);
/// Linux rtw8852b_rfk.c `_ch_setting` for every typed 5GHz 20MHz primary:
/// CFGCH channel plus `CFGCH_BAND1_5G`/`CFGCH_BAND0_5G`, 20MHz BW and the
/// critical all-path DAV/DDV readback.
fn smoke_rtw89_b_rf_synth_tunes_5ghz_band_bits_for_each_primary() -> TestResult {
    use narf_wireless::association::channel::Band;
    let Some(&(seed, lock, busy, count, _)) = CASES.first() else {
        return TestResult::Fail("RF frozen reference cases");
    };
    for primary in super::super::operating_channel::GHZ5 {
        let Some(profile) = Profile::new(Band::Ghz5, primary) else {
            return TestResult::Fail("typed5GHz primary refused");
        };
        let mut io = Model::new(seed, lock, u16::from(busy));
        let mut owner = Channel::default();
        // SAFETY: inert exclusively owned RF words; no native caller or grant.
        let result = ready(unsafe { owner.prepare_for_channel(&mut io, profile) });
        if result != Some(Ok(())) || owner.state() != State::SynthConfigured || io.count != count {
            return TestResult::Fail("5GHz primary RF synth/readback failed");
        }
        for p in 0..2 {
            for a in [RR_CFGCH, RR_CFGCH_V1] {
                let word = io.rf[p][Model::slot(a)];
                if word & RR_CFGCH_CH != u32::from(primary)
                    || word & RR_CFGCH_BAND0 != 0x100
                    || word & RR_CFGCH_BAND1 != 0x10000
                    || word & RR_CFGCH_BW != 0xc00
                {
                    return TestResult::Fail("RF channel word lost the 5GHz band/primary bits");
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_rf_synth_tunes_5ghz_band_bits_for_each_primary
);
/// rtw8852b_rfk.c `rtw8852b_ctrl_bw_ch`: `_ctrl_ch(chan->channel)` tunes the
/// center channel, `_bw_setting` sets CFGCH_BW_40M/80M on every DAV/DDV word
/// and `_set_rxbb_bw` writes the per-width RXBB LUT, readback-gated.
fn smoke_rtw89_b_rf_synth_tunes_wide_center_and_bandwidth_bits() -> TestResult {
    use super::super::operating_channel::Width;
    let Some(&(seed, lock, busy, count, _)) = CASES.first() else {
        return TestResult::Fail("RF frozen reference cases");
    };
    let rows = [
        (Profile::new_2ghz_40(1, true), 0x800),
        (Profile::new_5ghz(36, Width::Mhz40), 0x800),
        (Profile::new_5ghz(149, Width::Mhz80), 0x400),
    ];
    for (profile, bw) in rows {
        let Some(profile) = profile else {
            return TestResult::Fail("wide chandef refused");
        };
        let mut io = Model::new(seed, lock, u16::from(busy));
        let mut owner = Channel::default();
        // SAFETY: inert exclusively owned RF words; no native caller or grant.
        let result = ready(unsafe { owner.prepare_for_channel(&mut io, profile) });
        if result != Some(Ok(())) || owner.state() != State::SynthConfigured || io.count != count {
            return TestResult::Fail("wide RF synth/readback failed");
        }
        for p in 0..2 {
            for a in [RR_CFGCH, RR_CFGCH_V1] {
                let word = io.rf[p][Model::slot(a)];
                if word & RR_CFGCH_CH != u32::from(profile.center())
                    || word & RR_CFGCH_BW != bw
                    || word & RR_CFGCH_BW2 == 0
                {
                    return TestResult::Fail("RF word lost the wide center/bandwidth bits");
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_b_rf_synth_tunes_wide_center_and_bandwidth_bits
);
/// rtw8851b_rfk.c `rtw8851b_set_channel_rf`: path A only (both RR_CFGCH
/// words and RXBB LB), path B never touched.
fn smoke_rtw89_n51_rf_channel_programs_path_a_only() -> TestResult {
    let Some(profile) = Profile::new_5ghz(36, Width::Mhz80) else {
        return TestResult::Fail("5GHz 80MHz profile refused");
    };
    let mut io = Model::new(0x5a, 0, 0);
    let untouched = io.rf[1];
    let mut owner = Channel::default();
    // SAFETY: owned inert RF model only.
    if ready(unsafe { owner.prepare_for_channel_51(&mut io, profile) }) != Some(Ok(()))
        || owner.state() != State::SynthConfigured
    {
        return TestResult::Fail("RTL8851B RF channel failed on a ready model");
    }
    if io.rf[1] != untouched {
        return TestResult::Fail("RTL8851B RF channel wrote RF path B");
    }
    let bw = (CFGCH_BW_80M << RR_CFGCH_BW.trailing_zeros()) & RR_CFGCH_BW;
    for a in [RR_CFGCH, RR_CFGCH_V1] {
        let word = io.rf[0][Model::slot(a)];
        if word & RR_CFGCH_CH != 42 || word & RR_CFGCH_BW != bw || word & RR_CFGCH_BW2 == 0 {
            return TestResult::Fail("RTL8851B path-A RF word differs from _ch/_bw_setting");
        }
    }
    if io.rf[0][Model::slot(RR_LUTWD0)] & RR_LUTWD0_LB != 0xb {
        return TestResult::Fail("RTL8851B RXBB 80MHz LB differs from _set_rxbb_bw");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89",
    smoke_rtw89_n51_rf_channel_programs_path_a_only
);
