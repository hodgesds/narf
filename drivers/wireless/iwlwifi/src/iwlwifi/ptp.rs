// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! PTP hardware clock over the firmware GP2 timer (Linux mld/ptp.c and
//! mvm/ptp.c, "iwlwifi-PTP"): a µs GP2 read with wraparound tracking,
//! `adjtime` as a software delta and `adjfine` as a scaled frequency
//! applied since the last scale update; `settime` is unsupported, as in
//! Linux. `getcrosststamp` (WNM_PLATFORM_PTM_REQUEST_CMD) has no NARF
//! `HardwareClock` hook and is not provided.
use alloc::sync::{Arc, Weak};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbWeak;

/// `PTP_SCALE_FACTOR`: 1 ppm is 2^16 scaled_ppm, so the unit rate is
/// 65536 * 10^6.
const SCALE_FACTOR: u64 = 65_536_000_000;
/// `IWL_PTP_GP2_WRAP` (32-bit µs counter).
const GP2_WRAP: u64 = 0x1_0000_0000;
/// `IWL_PTP_WRAP_THRESHOLD_USEC`.
const WRAP_THRESHOLD_USEC: u32 = 5000;
/// `IWL_PTP_WRAP_TIME`: GP2 is read at least this often (the counter
/// wraps every ~71.6 minutes).
pub(super) const WRAP_TIME_MS: u64 = 3600 * 1000;
/// Before the next try of a read that found the device in use.
const BUSY_RETRY_MS: u64 = 100;
/// `iwl_base_params.gp2_reg_addr`: cfg/22000.c, and ax210/bz/sc/dr.
pub(super) const GP2_REG_22000: u32 = 0x00a0_2c68;
pub(super) const GP2_REG_AX210: u32 = 0x00d0_2c68;
/// The value `iwl_mld_get_systime` rejects (`0x5a5a5a5a`).
pub(super) const GP2_INVALID: u32 = 0x5a5a_5a5a;

/// `struct ptp_data` arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Clock {
    last_gp2: u32,
    wrap_counter: u32,
    scale_update_gp2: u32,
    scale_update_adj_time_ns: u64,
    delta: i64,
    scaled_freq: u64,
}

fn mul_div(a: u64, b: u64, c: u64) -> u64 {
    (u128::from(a) * u128::from(b) / u128::from(c)) as u64
}

impl Clock {
    pub(super) const fn new() -> Self {
        Self {
            last_gp2: 0,
            wrap_counter: 0,
            scale_update_gp2: 0,
            scale_update_adj_time_ns: 0,
            delta: 0,
            scaled_freq: SCALE_FACTOR,
        }
    }

    /// `iwl_mld_ptp_update_new_read`: a lower value within the threshold is
    /// an old read and ignored; a larger step back is a wraparound.
    pub(super) fn update_new_read(&mut self, gp2: u32) {
        if gp2 < self.last_gp2 {
            if self.last_gp2 - gp2 < WRAP_THRESHOLD_USEC {
                return;
            }
            self.wrap_counter = self.wrap_counter.wrapping_add(1);
        }
        self.last_gp2 = gp2;
    }

    /// `iwl_mld_ptp_get_adj_time` for a GP2 time in ns.
    pub(super) fn adj_time(&mut self, base_time_ns: u64) -> u64 {
        self.update_new_read((base_time_ns / 1000) as u32);
        let base =
            base_time_ns.wrapping_add(u64::from(self.wrap_counter).wrapping_mul(GP2_WRAP * 1000));
        let scale_ns = u64::from(self.scale_update_gp2) * 1000;
        let scaled_diff = if base < scale_ns {
            -(mul_div(scale_ns - base, self.scaled_freq, SCALE_FACTOR) as i64)
        } else {
            mul_div(base - scale_ns, self.scaled_freq, SCALE_FACTOR) as i64
        };
        self.scale_update_adj_time_ns
            .wrapping_add_signed(self.delta)
            .wrapping_add_signed(scaled_diff)
    }

    /// `iwl_mld_ptp_adjtime`.
    pub(super) fn adjtime(&mut self, delta: i64) {
        self.delta = self.delta.wrapping_add(delta);
    }

    /// `iwl_mld_ptp_adjfine`: fold the current delta, wraps and previous
    /// frequency into the new scale origin at `gp2`, then apply
    /// `scaled_ppm`.
    pub(super) fn adjfine(&mut self, gp2: u32, scaled_ppm: i64) {
        self.scale_update_adj_time_ns = self.adj_time(u64::from(gp2) * 1000);
        self.scale_update_gp2 = gp2;
        self.delta = 0;
        self.wrap_counter = 0;
        self.scaled_freq = SCALE_FACTOR.wrapping_add_signed(scaled_ppm);
    }
}

/// A device whose transport can read GP2 synchronously.
pub(super) trait Gp2: Send + Sync {
    /// `iwl_mld_get_systime` / `iwl_mvm_get_systime`.
    fn read_gp2(&self) -> Result<u32, i32>;
}

/// The registered PHC (`ptp_clock_info`).
pub(super) struct Phc {
    device: TcbWeak<dyn Gp2>,
    clock: IrqSafeSpinLock<Clock>,
}

impl core::fmt::Debug for Phc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("iwlwifi-PTP")
    }
}

impl Phc {
    fn gp2(&self) -> Result<u32, i32> {
        self.device.upgrade().ok_or(19)?.read_gp2()
    }
    /// `iwl_mld_ptp_work`: keep the wrap counter current. `false` if the
    /// device was in use, which passes.
    pub(super) fn sample(&self) -> bool {
        match self.gp2() {
            Ok(gp2) => {
                self.clock.lock().update_new_read(gp2);
                true
            }
            Err(error) => error != 16,
        }
    }
}

impl narf_time::phc::HardwareClock for Phc {
    /// `iwl_mld_ptp_gettime` (-EIO when GP2 cannot be read).
    fn read_ns(&self) -> Result<u64, i32> {
        let gp2 = self.gp2().map_err(|_| 5)?;
        Ok(self.clock.lock().adj_time(u64::from(gp2) * 1000))
    }
    /// `iwl_mld_ptp_settime`: -EOPNOTSUPP.
    fn set_ns(&self, _ns: u64) -> Result<(), i32> {
        Err(95)
    }
    /// `iwl_mld_ptp_adjtime`; the frequency stays with `adjfine`.
    fn adjust(&self, delta_ns: i64, _ppb: i32) -> Result<(), i32> {
        self.clock.lock().adjtime(delta_ns);
        Ok(())
    }
    /// `ptp_clock_info.max_adj = 0x7fffffff`.
    fn max_adjust_ppb(&self) -> u32 {
        0x7fff_ffff
    }
    /// `iwl_mld_ptp_adjfine` (-EBUSY when GP2 cannot be read).
    fn adjfine(&self, scaled_ppm: i64) -> Result<(), i32> {
        let gp2 = self.gp2().map_err(|_| 16)?;
        self.clock.lock().adjfine(gp2, scaled_ppm);
        Ok(())
    }
}

/// Registered clocks, by device identity (`iwl_mld_ptp_init` once per
/// op-mode start; NARF devices live until shutdown).
static CLOCKS: IrqSafeSpinLock<alloc::vec::Vec<(usize, u32, Arc<Phc>)>> =
    IrqSafeSpinLock::new(alloc::vec::Vec::new());

/// Register the PHC of `device` (idempotent) and return its index. Out of
/// line: it runs inside the async boot/publish chain (build/frame-budget.txt).
#[inline(never)]
pub(super) fn register(device: &TcbArc<dyn Gp2>) -> u32 {
    let key = TcbArc::as_ptr(device) as *const () as usize;
    if let Some((_, index, _)) = CLOCKS.lock().iter().find(|(k, _, _)| *k == key) {
        return *index;
    }
    let phc = narf_lib::sync::shared_arc(Phc {
        device: TcbArc::downgrade(device),
        clock: IrqSafeSpinLock::new(Clock::new()),
    });
    let index = narf_time::phc::register(phc.clone());
    CLOCKS.lock().push((key, index, phc));
    // The ptp_data.dwork re-read: one task per clock while its device lives.
    let watch = TcbArc::downgrade(device);
    let clock = CLOCKS
        .lock()
        .iter()
        .find(|(k, _, _)| *k == key)
        .map(|(_, _, phc)| Arc::downgrade(phc));
    narf_scheduler::spawn(async move {
        loop {
            narf_time::sleep_ms(WRAP_TIME_MS).await;
            if watch.upgrade().is_none() {
                break;
            }
            // Linux waits for the device here. The pump uses it on the CPU of
            // the vector; a read that is left out would miss a wrap.
            while let Some(phc) = clock.as_ref().and_then(Weak::upgrade) {
                if phc.sample() {
                    break;
                }
                drop(phc);
                narf_time::sleep_ms(BUSY_RETRY_MS).await;
            }
        }
    });
    index
}

/// `iwl_mvm_ptp_get_adj_time` on the clock registered for the device at
/// `key` (its `Arc` data pointer), for a GP2 time in ns.
pub(super) fn adj_time(key: *const (), base_time_ns: u64) -> Option<u64> {
    let phc = CLOCKS
        .lock()
        .iter()
        .find(|(k, _, _)| *k == key as usize)
        .map(|(_, _, phc)| phc.clone())?;
    let time = phc.clock.lock().adj_time(base_time_ns);
    Some(time)
}

#[cfg(feature = "kernel-test")]
#[path = "ptp_tests.rs"]
mod tests;
