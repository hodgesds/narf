// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PTP hardware clock's op-channel records (`kabi_ctl_abi.rs` has the
//! channel and its plumbing). Shared source, like `kabi_ctl_abi.rs`: the
//! kernel (`kabi_ptp.rs`) and a module's OS layer compile it, its mount
//! point providing `super::abi` (the plumbing) and `super::phc`
//! (`narf_time::phc` or the module's mirror).

#![allow(dead_code)]

use alloc::vec::Vec;
use core::mem::size_of;

use super::abi::{Pod, Reader, Writer};

macro_rules! pod {
    ($($t:ty = $n:expr),* $(,)?) => {
        $(
            // SAFETY: integer / byte-array fields only, and the size assert
            // below proves there is no padding between or after them.
            unsafe impl Pod for $t {}
            const _: () = assert!(size_of::<$t>() == $n);
        )*
    };
}

// ── PTP hardware clock ──────────────────────────────────────────────
//
// `ptp_clock_info`'s static half (`max_adj`, the channel and pin counts,
// `pin_config`, `pps`, the supported flags, `getmaxphase`) crosses once, at
// registration ([`encode_phc_info`]), as Linux's `ptp_clock_register` copies
// it; the ops are calls.

/// `gettime64` → [`CU64`].
pub const PHC_OP_READ_NS: u32 = 1;
/// `settime64` ← [`CU64`].
pub const PHC_OP_SET_NS: u32 = 2;
/// `adjtime` ← [`CPhcAdjust`].
pub const PHC_OP_ADJUST: u32 = 3;
/// `frequency_ppb` → [`CU32`] (an `i32`).
pub const PHC_OP_FREQUENCY_PPB: u32 = 4;
/// `adjfine` ← [`CU64`] (an `i64` `scaled_ppm`).
pub const PHC_OP_ADJFINE: u32 = 5;
/// `adjphase` ← [`CU32`] (an `i32`).
pub const PHC_OP_ADJPHASE: u32 = 6;
/// `enable(rq, on)` ← [`CClockRequest`].
pub const PHC_OP_ENABLE: u32 = 7;
/// `verify(pin, func, chan)` ← [`CU32x3`].
pub const PHC_OP_VERIFY: u32 = 8;

/// `narf_phc_clock_event`'s kinds (`struct ptp_clock_event.type`).
pub const PHC_EVENT_EXTTS: u32 = 0;
pub const PHC_EVENT_EXTOFF: u32 = 1;
pub const PHC_EVENT_PPS: u32 = 2;

/// `adjust(delta_ns, ppb)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CPhcAdjust {
    pub delta_ns: i64,
    pub ppb: i32,
    pub _pad: u32,
}

/// `ptp_clock_info`'s static fields (then `n_pins` × [`CPinDesc`]).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CPhcInfo {
    pub max_adj: u32,
    pub n_ext_ts: u32,
    pub n_per_out: u32,
    pub supported_extts_flags: u32,
    pub supported_perout_flags: u32,
    pub max_phase_adj: i32,
    pub n_pins: u32,
    pub pps: u8,
    pub has_max_phase_adj: u8,
    pub _pad: [u8; 2],
}

/// `PinDesc`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CPinDesc {
    pub name: [u8; 64],
    pub index: u32,
    pub func: u32,
    pub chan: u32,
}

impl Default for CPinDesc {
    fn default() -> Self {
        Self {
            name: [0; 64],
            index: 0,
            func: 0,
            chan: 0,
        }
    }
}

/// `PtpTime`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CPtpTime {
    pub sec: i64,
    pub nsec: u32,
    pub _pad: u32,
}

/// `enable(ClockRequest, on)`: `kind` 0 EXTTS (`index`, `flags`), 1 PEROUT
/// (all of `PerOutRequest`), 2 PPS.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CClockRequest {
    pub start: CPtpTime,
    pub period: CPtpTime,
    pub on_time: CPtpTime,
    pub kind: u32,
    pub index: u32,
    pub flags: u32,
    pub on: u32,
}

pod!(
    CPhcAdjust = 16,
    CPhcInfo = 32,
    CPinDesc = 76,
    CPtpTime = 16,
    CClockRequest = 64,
);

use super::phc as p;

impl CPtpTime {
    pub fn from_phc(t: &p::PtpTime) -> Self {
        Self {
            sec: t.sec,
            nsec: t.nsec,
            _pad: 0,
        }
    }
    pub fn to_phc(&self) -> p::PtpTime {
        p::PtpTime {
            sec: self.sec,
            nsec: self.nsec,
        }
    }
}

impl CClockRequest {
    pub fn from_phc(rq: &p::ClockRequest, on: bool) -> Self {
        let mut c = Self {
            on: u32::from(on),
            ..Self::default()
        };
        match rq {
            p::ClockRequest::ExtTs { index, flags } => {
                c.kind = 0;
                c.index = *index;
                c.flags = *flags;
            }
            p::ClockRequest::PerOut(r) => {
                c.kind = 1;
                c.index = r.index;
                c.flags = r.flags;
                c.start = CPtpTime::from_phc(&r.start);
                c.period = CPtpTime::from_phc(&r.period);
                c.on_time = CPtpTime::from_phc(&r.on);
            }
            p::ClockRequest::Pps => c.kind = 2,
        }
        c
    }
    /// The request and `on`; `None` for an unknown kind.
    pub fn to_phc(&self) -> Option<(p::ClockRequest, bool)> {
        let rq = match self.kind {
            0 => p::ClockRequest::ExtTs {
                index: self.index,
                flags: self.flags,
            },
            1 => p::ClockRequest::PerOut(p::PerOutRequest {
                index: self.index,
                flags: self.flags,
                start: self.start.to_phc(),
                period: self.period.to_phc(),
                on: self.on_time.to_phc(),
            }),
            2 => p::ClockRequest::Pps,
            _ => return None,
        };
        Some((rq, self.on != 0))
    }
}

/// The static clock description `narf_phc_register` carries.
pub fn encode_phc_info(c: &dyn p::HardwareClock) -> Vec<u8> {
    let pins = c.pin_config();
    let phase = c.max_phase_adj();
    let info = CPhcInfo {
        max_adj: c.max_adjust_ppb(),
        n_ext_ts: c.n_ext_ts(),
        n_per_out: c.n_per_out(),
        supported_extts_flags: c.supported_extts_flags(),
        supported_perout_flags: c.supported_perout_flags(),
        max_phase_adj: phase.unwrap_or(0),
        n_pins: pins.len() as u32,
        pps: u8::from(c.pps()),
        has_max_phase_adj: u8::from(phase.is_some()),
        _pad: [0; 2],
    };
    let mut w = Writer::new();
    w.pod(&info);
    for pin in &pins {
        w.pod(&CPinDesc {
            name: pin.name,
            index: pin.index,
            func: pin.func,
            chan: pin.chan,
        });
    }
    w.finish()
}

/// [`encode_phc_info`]'s record and pins.
pub fn decode_phc_info(bytes: &[u8]) -> Option<(CPhcInfo, Vec<p::PinDesc>)> {
    let mut r = Reader::new(bytes);
    let info: CPhcInfo = r.pod()?;
    if info.n_pins as usize > bytes.len() / size_of::<CPinDesc>() {
        return None;
    }
    let mut pins = Vec::with_capacity(info.n_pins as usize);
    for _ in 0..info.n_pins {
        let c: CPinDesc = r.pod()?;
        pins.push(p::PinDesc {
            name: c.name,
            index: c.index,
            func: c.func,
            chan: c.chan,
        });
    }
    Some((info, pins))
}
