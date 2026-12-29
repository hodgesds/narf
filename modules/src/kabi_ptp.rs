// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of the PTP exports (`kabi.rs`): a module's hardware clock
//! (`narf_phc_register` / `_unregister`, `narf_phc_clock_event`) and the
//! wall clock it initialises from (`narf_wall_time`). Its hardware
//! timestamps ride the datapath (`narf_netif_rx_meta`, and the TX
//! timestamp delivery of `kabi_data*.rs`).
//!
//! The clock is `narf_time::phc::HardwareClock` over an [`OpChannel`]:
//! `ptp_clock_info`'s static fields and pin table are the registration's
//! (Linux's `ptp_clock_register` copies them too), each op is one call of
//! the module's callback. The registry entry is the kernel's, so
//! `/dev/ptpN`, `PTP_CLOCK_GETCAPS`, the pin table and the event queues are
//! exactly a built-in driver's; unregistration (or the device context's
//! retirement) leaves open descriptors on a clock whose ops answer
//! `-ENODEV`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_time::phc;

use crate::kabi_ctl::{abi, OpChannel};

/// The PHC records (`modules/src/kabi_ptp_abi.rs`).
#[path = "kabi_ptp_abi.rs"]
pub mod ptp_abi;

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOENT: i32 = -2;

/// A module's `ptp_clock`.
#[derive(Debug)]
struct ModuleClock {
    ch: OpChannel,
    info: ptp_abi::CPhcInfo,
    pins: narf_lib::tcb_arena::TcbVec<phc::PinDesc>,
}

impl ModuleClock {
    fn set(&self, op: u32, req: &[u8]) -> Result<(), i32> {
        self.ch.call(op, req).map(|_| ())
    }
}

impl phc::HardwareClock for ModuleClock {
    fn read_ns(&self) -> Result<u64, i32> {
        self.ch
            .get::<abi::CU64>(ptp_abi::PHC_OP_READ_NS, &[])
            .map(|c| c.v)
    }
    fn set_ns(&self, ns: u64) -> Result<(), i32> {
        self.set(ptp_abi::PHC_OP_SET_NS, abi::bytes_of(&abi::CU64 { v: ns }))
    }
    fn adjust(&self, delta_ns: i64, ppb: i32) -> Result<(), i32> {
        self.set(
            ptp_abi::PHC_OP_ADJUST,
            abi::bytes_of(&ptp_abi::CPhcAdjust {
                delta_ns,
                ppb,
                _pad: 0,
            }),
        )
    }
    fn frequency_ppb(&self) -> i32 {
        self.ch
            .get::<abi::CU32>(ptp_abi::PHC_OP_FREQUENCY_PPB, &[])
            .map_or(0, |c| c.v as i32)
    }
    fn max_adjust_ppb(&self) -> u32 {
        self.info.max_adj
    }
    fn adjfine(&self, scaled_ppm: i64) -> Result<(), i32> {
        self.set(
            ptp_abi::PHC_OP_ADJFINE,
            abi::bytes_of(&abi::CU64 {
                v: scaled_ppm as u64,
            }),
        )
    }
    fn max_phase_adj(&self) -> Option<i32> {
        (self.info.has_max_phase_adj != 0).then_some(self.info.max_phase_adj)
    }
    fn adjphase(&self, phase: i32) -> Result<(), i32> {
        self.set(
            ptp_abi::PHC_OP_ADJPHASE,
            abi::bytes_of(&abi::CU32 { v: phase as u32 }),
        )
    }
    fn n_ext_ts(&self) -> u32 {
        self.info.n_ext_ts
    }
    fn n_per_out(&self) -> u32 {
        self.info.n_per_out
    }
    fn pps(&self) -> bool {
        self.info.pps != 0
    }
    fn pin_config(&self) -> Vec<phc::PinDesc> {
        self.pins.iter().cloned().collect()
    }
    fn supported_extts_flags(&self) -> u32 {
        self.info.supported_extts_flags
    }
    fn supported_perout_flags(&self) -> u32 {
        self.info.supported_perout_flags
    }
    fn enable(&self, request: &phc::ClockRequest, on: bool) -> Result<(), i32> {
        self.set(
            ptp_abi::PHC_OP_ENABLE,
            abi::bytes_of(&ptp_abi::CClockRequest::from_phc(request, on)),
        )
    }
    fn verify(&self, pin: u32, func: u32, chan: u32) -> Result<(), i32> {
        self.set(
            ptp_abi::PHC_OP_VERIFY,
            abi::bytes_of(&abi::CU32x3 {
                a: pin,
                b: func,
                c: chan,
            }),
        )
    }
}

struct PhcReg {
    owner: u64,
    dev: u64,
    index: u32,
    clock: Arc<ModuleClock>,
}

static PHCS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<PhcReg>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `ptp_clock_register(&info, &pdev->dev)`: the module's clock in the PHC
/// registry; its index (`/dev/ptpN`, `ptp_clock_index`).
pub(crate) fn phc_register(
    owner: u64,
    dev: u64,
    info: &[u8],
    version: u32,
    callback: abi::CtlFn,
    cookie: u64,
) -> Result<u32, i32> {
    if version != abi::CTL_ABI_VERSION {
        return Err(abi::EPROTO);
    }
    let (info, pins) = ptp_abi::decode_phc_info(info).ok_or(EINVAL)?;
    if !narf_bus::driver_match::module_device_live(owner, dev) {
        return Err(ENODEV);
    }
    let clock = narf_lib::sync::shared_arc(ModuleClock {
        ch: OpChannel::new(owner, dev, callback, cookie),
        info,
        pins: pins.into_iter().collect(),
    });
    let index = phc::register(clock.clone());
    PHCS.lock().push(PhcReg {
        owner,
        dev,
        index,
        clock,
    });
    Ok(index)
}

fn take(owner: u64, dev: u64, index: Option<u32>) -> Vec<PhcReg> {
    let mut g = PHCS.lock();
    let mut out = Vec::new();
    let mut i = 0;
    while i < g.len() {
        let r = &g[i];
        if r.owner == owner && r.dev == dev && index.is_none_or(|x| x == r.index) {
            out.push(g.swap_remove(i));
        } else {
            i += 1;
        }
    }
    out
}

fn release(regs: Vec<PhcReg>) {
    for r in regs {
        r.clock.ch.retire();
        phc::unregister(r.index);
    }
}

/// `ptp_clock_unregister`.
pub(crate) fn phc_unregister(owner: u64, dev: u64, index: u32) -> i32 {
    let regs = take(owner, dev, Some(index));
    if regs.is_empty() {
        return ENOENT;
    }
    release(regs);
    0
}

/// `ptp_clock_event(ptp, event)` from the clock's owner: `kind` 0 EXTTS
/// (`value` the timestamp in ns), 1 EXTOFF (`value` an `i64` offset), 2
/// PPS.
pub(crate) fn phc_clock_event(
    owner: u64,
    dev: u64,
    index: u32,
    kind: u32,
    channel: u32,
    value: u64,
) -> i32 {
    let owns = PHCS
        .lock()
        .iter()
        .any(|r| r.owner == owner && r.dev == dev && r.index == index);
    if !owns {
        return ENOENT;
    }
    let event = match kind {
        ptp_abi::PHC_EVENT_EXTTS => phc::ClockEvent::ExtTs {
            index: channel,
            timestamp_ns: value,
        },
        ptp_abi::PHC_EVENT_EXTOFF => phc::ClockEvent::ExtOff {
            index: channel,
            offset_ns: value as i64,
        },
        ptp_abi::PHC_EVENT_PPS => phc::ClockEvent::Pps,
        _ => return EINVAL,
    };
    if phc::clock_event(index, event) {
        0
    } else {
        ENOENT
    }
}

/// `ktime_get_real_ts64`: `(seconds, nanoseconds)` since the epoch.
pub(crate) fn wall_time() -> (i64, u32) {
    let w = narf_time::now_wall();
    (w.secs, w.nanos)
}

/// A retired device context: its clocks leave the registry.
pub(crate) fn retire_token(owner: u64, token: u64) {
    release(take(owner, token, None));
}

// ── In-kernel smokes ────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

static PHC_SEEN: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, narf_lib::tcb_arena::TcbVec<u8>)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `narf_phc_register`: the module's clock is a registry PHC whose static
/// half (caps, pins) is the registration's and whose ops reach the module;
/// events land on its descriptors; only the owner may post them.
fn smoke_kabi_ptp_clock_through_channel() -> TestResult {
    const OWNER: u64 = crate::symbols::KERNEL_MODULE_ID.0;
    const TOKEN: u64 = 0xffff_ff53;
    extern "C" fn clock(
        _cookie: u64,
        op: u32,
        req: *const u8,
        req_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        // SAFETY: the kernel lends `req_len` bytes.
        let req = unsafe { crate::kabi_ctl::arg_bytes(req, req_len) }.unwrap_or(&[]);
        PHC_SEEN.lock().push((op, req.iter().copied().collect()));
        match op {
            ptp_abi::PHC_OP_READ_NS => crate::kabi_ctl::test_reply(
                abi::bytes_of(&abi::CU64 { v: 123_456_789 }),
                out,
                cap,
                out_len,
            ),
            ptp_abi::PHC_OP_SET_NS | ptp_abi::PHC_OP_ADJFINE | ptp_abi::PHC_OP_ENABLE => {
                crate::kabi_ctl::test_reply(&[], out, cap, out_len)
            }
            _ => abi::EOPNOTSUPP,
        }
    }
    #[derive(Debug)]
    struct Info;
    impl phc::HardwareClock for Info {
        fn read_ns(&self) -> Result<u64, i32> {
            Err(95)
        }
        fn set_ns(&self, _: u64) -> Result<(), i32> {
            Err(95)
        }
        fn adjust(&self, _: i64, _: i32) -> Result<(), i32> {
            Err(95)
        }
        fn max_adjust_ppb(&self) -> u32 {
            999_999_999
        }
        fn n_ext_ts(&self) -> u32 {
            1
        }
        fn n_per_out(&self) -> u32 {
            1
        }
        fn pin_config(&self) -> Vec<phc::PinDesc> {
            alloc::vec![phc::PinDesc::new("AQ_GPIO0", 0, phc::PTP_PF_PEROUT, 0)]
        }
    }
    if narf_bus::driver_match::__install_module_netif_for_test(OWNER, TOKEN, [2, 0, 0, 0, 0x53, 1])
        .is_none()
    {
        return TestResult::Fail("device fixture unavailable");
    }
    PHC_SEEN.lock().clear();
    let info = ptp_abi::encode_phc_info(&Info);
    let Ok(index) = phc_register(OWNER, TOKEN, &info, abi::CTL_ABI_VERSION, clock, 7) else {
        narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
        return TestResult::Fail("module PHC registration refused");
    };
    let h = phc::open(index);
    let q = phc::subscribe(index);
    let enable = phc::ClockRequest::PerOut(phc::PerOutRequest {
        index: 0,
        flags: phc::PTP_PEROUT_DUTY_CYCLE,
        start: phc::PtpTime { sec: 5, nsec: 6 },
        period: phc::PtpTime { sec: 1, nsec: 0 },
        on: phc::PtpTime { sec: 0, nsec: 500 },
    });
    let checks = [
        phc_register(OWNER, TOKEN, &info, abi::CTL_ABI_VERSION + 1, clock, 7) == Err(abi::EPROTO),
        h.as_ref()
            .is_some_and(|h| h.clock().read_ns() == Ok(123_456_789)),
        h.as_ref().is_some_and(|h| h.clock().set_ns(42) == Ok(())),
        h.as_ref()
            .is_some_and(|h| h.clock().adjfine(-65_536) == Ok(())),
        h.as_ref()
            .is_some_and(|h| h.clock().enable(&enable, true) == Ok(())),
        h.as_ref()
            .is_some_and(|h| h.clock().verify(0, 1, 0) == Err(95)),
        phc::caps(index)
            .is_some_and(|c| c.max_adj == 999_999_999 && c.n_pins == 1 && c.n_per_out == 1),
        h.as_ref().is_some_and(|h| {
            h.pin_get(0)
                .is_ok_and(|p| p.name.starts_with(b"AQ_GPIO0\0"))
        }),
        {
            let seen = PHC_SEEN.lock();
            seen.iter().any(|(op, r)| {
                *op == ptp_abi::PHC_OP_ENABLE
                    && abi::read_pod::<ptp_abi::CClockRequest>(r).and_then(|c| c.to_phc())
                        == Some((enable, true))
            }) && seen.iter().any(|(op, r)| {
                *op == ptp_abi::PHC_OP_ADJFINE
                    && abi::read_pod::<abi::CU64>(r).is_some_and(|c| c.v as i64 == -65_536)
            })
        },
        phc_clock_event(OWNER + 1, TOKEN, index, ptp_abi::PHC_EVENT_EXTTS, 0, 9) == ENOENT,
        phc_clock_event(OWNER, TOKEN, index, 9, 0, 9) == EINVAL,
        q.as_ref().is_some_and(|q| q.mask_enable(0).is_ok())
            && phc_clock_event(
                OWNER,
                TOKEN,
                index,
                ptp_abi::PHC_EVENT_EXTTS,
                0,
                5_000_000_007,
            ) == 0
            && q.as_ref().is_some_and(|q| {
                q.pop(1)
                    .first()
                    .is_some_and(|e| e.t == phc::PtpTime { sec: 5, nsec: 7 })
            }),
        phc_unregister(OWNER, TOKEN, index) == 0,
        phc_unregister(OWNER, TOKEN, index) == ENOENT,
        // An open descriptor outlives the registration; its ops refuse.
        h.as_ref().is_some_and(|h| h.clock().read_ns() == Err(19)),
        wall_time().1 < 1_000_000_000,
    ];
    narf_bus::driver_match::__remove_module_device_for_test(TOKEN);
    retire_token(OWNER, TOKEN);
    if let Some(i) = checks.iter().position(|ok| !ok) {
        narf_console::write_str(&alloc::format!("kabi-ptp: check {i} failed\n"));
        return TestResult::Fail("module PHC did not cross the KABI");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_ptp_clock_through_channel);
