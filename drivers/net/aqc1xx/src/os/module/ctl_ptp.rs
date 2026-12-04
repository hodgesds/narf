// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The module build's PTP framework names: `narf_time::phc` (the kernel's
//! `HardwareClock` and its types, `time/src/phc.rs` text kept identical,
//! with `register` / `unregister` / `clock_event` over `narf_phc_*`),
//! `narf_time::now_wall` (`narf_wall_time`) and `narf_console`.
//!
//! `aq_ptp.c` (`ptp.rs`) is the same file in both builds. Its
//! `AqPtpClock` is registered with the kernel's PHC registry
//! (`modules/src/kabi_ptp.rs`): `ptp_clock_info`'s static half and pins at
//! registration, every op a call of [`phc_upcall`].

use super::ctl::abi;

/// The PHC records, compiled from the kernel's source.
#[path = "../../../../../../modules/src/kabi_ptp_abi.rs"]
pub(crate) mod ptp_abi;

/// `narf_time::phc`.
pub mod phc {
    #![allow(dead_code)]

    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use narf_module_rt::sync::SpinLock;

    use super::super::ctl::{abi, finish, next_cookie, req_bytes};
    use super::super::{ffi, rt};

    /// Linux `struct ptp_clock_time` (the `reserved` word is not kept).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
    pub struct PtpTime {
        pub sec: i64,
        pub nsec: u32,
    }
    impl PtpTime {
        /// The time in nanoseconds; `None` when negative or out of range.
        pub fn as_ns(&self) -> Option<u64> {
            u64::try_from(self.sec)
                .ok()?
                .checked_mul(1_000_000_000)?
                .checked_add(u64::from(self.nsec))
        }
    }

    // `struct ptp_extts_request.flags` / `ptp_extts_event.flags`.
    pub const PTP_ENABLE_FEATURE: u32 = 1 << 0;
    pub const PTP_RISING_EDGE: u32 = 1 << 1;
    pub const PTP_FALLING_EDGE: u32 = 1 << 2;
    pub const PTP_STRICT_FLAGS: u32 = 1 << 3;
    pub const PTP_EXT_OFFSET: u32 = 1 << 4;
    pub const PTP_EXTTS_EDGES: u32 = PTP_RISING_EDGE | PTP_FALLING_EDGE;
    pub const PTP_EXTTS_VALID_FLAGS: u32 =
        PTP_ENABLE_FEATURE | PTP_RISING_EDGE | PTP_FALLING_EDGE | PTP_STRICT_FLAGS | PTP_EXT_OFFSET;
    pub const PTP_EXTTS_V1_VALID_FLAGS: u32 =
        PTP_ENABLE_FEATURE | PTP_RISING_EDGE | PTP_FALLING_EDGE;
    pub const PTP_EXTTS_EVENT_VALID: u32 = PTP_ENABLE_FEATURE;
    // `struct ptp_perout_request.flags`.
    pub const PTP_PEROUT_ONE_SHOT: u32 = 1 << 0;
    pub const PTP_PEROUT_DUTY_CYCLE: u32 = 1 << 1;
    pub const PTP_PEROUT_PHASE: u32 = 1 << 2;
    pub const PTP_PEROUT_VALID_FLAGS: u32 =
        PTP_PEROUT_ONE_SHOT | PTP_PEROUT_DUTY_CYCLE | PTP_PEROUT_PHASE;
    // `enum ptp_pin_function`.
    pub const PTP_PF_NONE: u32 = 0;
    pub const PTP_PF_EXTTS: u32 = 1;
    pub const PTP_PF_PEROUT: u32 = 2;
    pub const PTP_PF_PHYSYNC: u32 = 3;
    /// `PTP_MAX_TIMESTAMPS`: per-descriptor event ring size (one slot is kept
    /// free, as in Linux `queue_free`).
    pub const PTP_MAX_TIMESTAMPS: usize = 128;
    /// `PTP_MAX_CHANNELS`: the per-descriptor channel mask width.
    pub const PTP_MAX_CHANNELS: u32 = 2048;

    /// Linux `struct ptp_perout_request` as the chardev hands it to `enable`:
    /// `start` is the phase instead when `PTP_PEROUT_PHASE` is set, `on` is
    /// meaningful only with `PTP_PEROUT_DUTY_CYCLE`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PerOutRequest {
        pub index: u32,
        pub flags: u32,
        pub start: PtpTime,
        pub period: PtpTime,
        pub on: PtpTime,
    }

    /// Linux `struct ptp_clock_request`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ClockRequest {
        /// `PTP_CLK_REQ_EXTTS`: channel `index`, `PTP_*` flags (the chardev
        /// adds `PTP_STRICT_FLAGS` for `PTP_EXTTS_REQUEST2`).
        ExtTs { index: u32, flags: u32 },
        /// `PTP_CLK_REQ_PEROUT`.
        PerOut(PerOutRequest),
        /// `PTP_CLK_REQ_PPS`.
        Pps,
    }

    /// Linux `struct ptp_pin_desc` (the reserved words are not kept).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PinDesc {
        /// NUL-padded name.
        pub name: [u8; 64],
        pub index: u32,
        /// `PTP_PF_*`.
        pub func: u32,
        pub chan: u32,
    }
    impl PinDesc {
        pub fn new(name: &str, index: u32, func: u32, chan: u32) -> Self {
            let mut n = [0u8; 64];
            let len = name.len().min(63);
            n[..len].copy_from_slice(&name.as_bytes()[..len]);
            Self {
                name: n,
                index,
                func,
                chan,
            }
        }
    }

    /// Linux `struct ptp_clock_event` as a driver reports it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ClockEvent {
        /// `PTP_CLOCK_EXTTS`: channel `index` latched `timestamp_ns`.
        ExtTs { index: u32, timestamp_ns: u64 },
        /// `PTP_CLOCK_EXTOFF`: channel `index` measured `offset_ns`.
        ExtOff { index: u32, offset_ns: i64 },
        /// `PTP_CLOCK_PPS`: NARF has no PPS subsystem; counted only.
        Pps,
    }

    /// Linux `struct ptp_extts_event` as `read(2)` on /dev/ptpN returns it.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ExtTsEvent {
        pub t: PtpTime,
        pub index: u32,
        pub flags: u32,
    }

    /// Linux `struct ptp_clock_caps` (cross-timestamping is not modelled and
    /// reads 0).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ClockCaps {
        pub max_adj: u32,
        pub n_ext_ts: u32,
        pub n_per_out: u32,
        pub pps: bool,
        pub n_pins: u32,
        /// `adjust_phase`: the clock has `adjphase` + `getmaxphase`.
        pub adjust_phase: bool,
        /// `max_phase_adj` (ns), 0 without `adjust_phase`.
        pub max_phase_adj: i32,
    }

    /// Linux `scaled_ppm_to_ppb`: `(1 + ppm) * 125 >> 13`.
    pub const fn scaled_ppm_to_ppb(scaled_ppm: i64) -> i64 {
        ((1 + scaled_ppm) * 125) >> 13
    }

    pub trait HardwareClock: core::fmt::Debug + Send + Sync {
        fn read_ns(&self) -> Result<u64, i32>;
        fn set_ns(&self, ns: u64) -> Result<(), i32>;
        fn adjust(&self, delta_ns: i64, ppb: i32) -> Result<(), i32>;
        fn frequency_ppb(&self) -> i32 {
            0
        }
        fn max_adjust_ppb(&self) -> u32;
        /// Linux `ptp_clock_info.adjfine(scaled_ppm)` (ppm with a 16-bit
        /// fraction, the `timex.freq` unit). The default keeps the ppb path:
        /// `adjust(0, scaled_ppm * 1000 / 65536)` (-EINVAL past i32). Atlantic
        /// `aq_ptp_adjfine` overrides it and converts with
        /// [`scaled_ppm_to_ppb`].
        fn adjfine(&self, scaled_ppm: i64) -> Result<(), i32> {
            let ppb = i32::try_from((i128::from(scaled_ppm) * 1000) / 65536).map_err(|_| 22)?;
            self.adjust(0, ppb)
        }
        /// `ptp_clock_info.getmaxphase()` of a clock that has `adjphase`:
        /// the largest phase offset (ns) `adjphase` accepts. `None` (the
        /// default) is a clock without `adjphase` / `getmaxphase` (igc,
        /// Atlantic): `ADJ_OFFSET` is -EOPNOTSUPP and GETCAPS reports
        /// `adjust_phase` 0.
        fn max_phase_adj(&self) -> Option<i32> {
            None
        }
        /// `ptp_clock_info.adjphase(phase)`: hand a phase offset (ns, already
        /// within `±max_phase_adj`) to the clock's internal servo. Only called
        /// when [`max_phase_adj`](Self::max_phase_adj) is `Some`.
        fn adjphase(&self, _phase: i32) -> Result<(), i32> {
            Err(95)
        }
        /// `ptp_clock_info.n_ext_ts`: external timestamp channels.
        fn n_ext_ts(&self) -> u32 {
            0
        }
        /// `ptp_clock_info.n_per_out`: periodic output channels.
        fn n_per_out(&self) -> u32 {
            0
        }
        /// `ptp_clock_info.pps`: the clock can raise PPS events.
        fn pps(&self) -> bool {
            false
        }
        /// `ptp_clock_info.pin_config`, read once by [`register`] (`n_pins` is
        /// its length); the registry then owns the live table.
        fn pin_config(&self) -> Vec<PinDesc> {
            Vec::new()
        }
        /// `ptp_clock_info.supported_extts_flags`.
        fn supported_extts_flags(&self) -> u32 {
            0
        }
        /// `ptp_clock_info.supported_perout_flags`.
        fn supported_perout_flags(&self) -> u32 {
            0
        }
        /// `ptp_clock_info.enable(rq, on)` (Atlantic
        /// `aq_ptp_gpio_feature_enable`).
        fn enable(&self, _request: &ClockRequest, _on: bool) -> Result<(), i32> {
            Err(95)
        }
        /// `ptp_clock_info.verify(pin, func, chan)` (Atlantic `aq_ptp_verify`);
        /// an error makes `PTP_PIN_SETFUNC` fail with -EOPNOTSUPP.
        fn verify(&self, _pin: u32, _func: u32, _chan: u32) -> Result<(), i32> {
            Err(95)
        }
    }

    struct Reg {
        cookie: u64,
        index: u32,
        dev: u64,
        clock: Arc<dyn HardwareClock>,
    }

    static CLOCKS: SpinLock<Vec<Reg>> = SpinLock::new(Vec::new());

    /// `ptp_clock_register` for the probing function (`narf_phc_register`):
    /// the kernel's index, `u32::MAX` when refused.
    pub fn register(clock: Arc<dyn HardwareClock>) -> u32 {
        let dev = match rt::probing_token() {
            0 => rt::dma_token(),
            t => t,
        };
        let info = super::ptp_abi::encode_phc_info(&*clock);
        let cookie = next_cookie();
        CLOCKS.lock().push(Reg {
            cookie,
            index: u32::MAX,
            dev,
            clock,
        });
        let mut index = u32::MAX;
        // SAFETY: `phc_upcall` is a `CtlFn` in module text, withdrawn with
        // the device context; `info` and `index` are live.
        let r = unsafe {
            ffi::narf_phc_register(
                dev,
                info.as_ptr(),
                info.len(),
                abi::CTL_ABI_VERSION,
                phc_upcall as usize,
                cookie,
                &mut index,
            )
        };
        let mut g = CLOCKS.lock();
        if r != 0 {
            g.retain(|c| c.cookie != cookie);
            return u32::MAX;
        }
        if let Some(c) = g.iter_mut().find(|c| c.cookie == cookie) {
            c.index = index;
        }
        index
    }

    /// `ptp_clock_unregister`.
    pub fn unregister(index: u32) -> bool {
        let reg = {
            let mut g = CLOCKS.lock();
            let Some(i) = g.iter().position(|c| c.index == index) else {
                return false;
            };
            g.swap_remove(i)
        };
        // SAFETY: plain values; the KABI validates the device and index.
        unsafe { ffi::narf_phc_unregister(reg.dev, index) == 0 }
    }

    /// `ptp_clock_event` (`narf_phc_clock_event`).
    pub fn clock_event(index: u32, event: ClockEvent) -> bool {
        let Some(dev) = CLOCKS
            .lock()
            .iter()
            .find(|c| c.index == index)
            .map(|c| c.dev)
        else {
            return false;
        };
        let (kind, channel, value) = match event {
            ClockEvent::ExtTs {
                index,
                timestamp_ns,
            } => (super::ptp_abi::PHC_EVENT_EXTTS, index, timestamp_ns),
            ClockEvent::ExtOff { index, offset_ns } => {
                (super::ptp_abi::PHC_EVENT_EXTOFF, index, offset_ns as u64)
            }
            ClockEvent::Pps => (super::ptp_abi::PHC_EVENT_PPS, 0, 0),
        };
        // SAFETY: plain values; the KABI validates the device and index.
        unsafe { ffi::narf_phc_clock_event(dev, index, kind, channel, value) == 0 }
    }

    /// The PHC op channel's callback: one `ptp_clock_info` op.
    extern "C" fn phc_upcall(
        cookie: u64,
        op: u32,
        req: *const u8,
        req_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        let Some(clock) = CLOCKS
            .lock()
            .iter()
            .find(|c| c.cookie == cookie)
            .map(|c| c.clock.clone())
        else {
            return -19;
        };
        // SAFETY: the kernel lends `req_len` bytes for the call.
        let req = unsafe { req_bytes(req, req_len) };
        let r = (|| -> Result<alloc::vec::Vec<u8>, i32> {
            use super::ptp_abi::*;
            use abi::*;
            let pod = |b: &[u8]| Ok(b.to_vec());
            let none = |r: Result<(), i32>| r.map(|()| alloc::vec::Vec::new());
            match op {
                PHC_OP_READ_NS => pod(bytes_of(&CU64 {
                    v: clock.read_ns()?,
                })),
                PHC_OP_SET_NS => none(clock.set_ns(read_pod::<CU64>(req).ok_or(22)?.v)),
                PHC_OP_ADJUST => {
                    let c = read_pod::<CPhcAdjust>(req).ok_or(22)?;
                    none(clock.adjust(c.delta_ns, c.ppb))
                }
                PHC_OP_FREQUENCY_PPB => pod(bytes_of(&CU32 {
                    v: clock.frequency_ppb() as u32,
                })),
                PHC_OP_ADJFINE => none(clock.adjfine(read_pod::<CU64>(req).ok_or(22)?.v as i64)),
                PHC_OP_ADJPHASE => none(clock.adjphase(read_pod::<CU32>(req).ok_or(22)?.v as i32)),
                PHC_OP_ENABLE => {
                    let (rq, on) = read_pod::<CClockRequest>(req)
                        .and_then(|c| c.to_phc())
                        .ok_or(22)?;
                    none(clock.enable(&rq, on))
                }
                PHC_OP_VERIFY => {
                    let c = read_pod::<CU32x3>(req).ok_or(22)?;
                    none(clock.verify(c.a, c.b, c.c))
                }
                _ => Err(95),
            }
        })();
        finish(r, out, cap, out_len)
    }
}

/// `narf_time::now_wall` (`narf_wall_time`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct WallInstant {
    pub secs: i64,
    pub nanos: u32,
}

/// `ktime_get_real_ts64`.
pub fn now_wall() -> WallInstant {
    let (mut secs, mut nanos) = (0i64, 0u32);
    // SAFETY: two live outputs.
    let _ = unsafe { super::ffi::narf_wall_time(&mut secs, &mut nanos) };
    WallInstant { secs, nanos }
}

/// `narf_console`: the console `Writer` (`narf_printk`, one call per
/// formatted piece) and `klog!` (one line, one call).
pub mod narf_console {
    /// `narf_console::klog!`: a formatted line.
    macro_rules! klog {
        ($($arg:tt)*) => {
            $crate::os::module::rt::printk(&alloc::format!("{}\n", format_args!($($arg)*)))
        };
    }
    pub(crate) use klog;

    /// `narf_console::Writer`.
    #[derive(Debug)]
    pub struct Writer;

    impl core::fmt::Write for Writer {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            if !s.is_empty() {
                // SAFETY: `s` is live for the call.
                let _ = unsafe { super::super::ffi::narf_printk(s.as_ptr(), s.len()) };
            }
            Ok(())
        }
    }
}
