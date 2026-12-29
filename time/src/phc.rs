// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Precision hardware clock registry. Device lifetime is retained by open
//! descriptors; unregistration never redirects an old fd to a new device.
//!
//! Beyond read/set/adjust, a clock describes the Linux `ptp_clock_info`
//! auxiliary functions — external timestamp channels (`n_ext_ts`),
//! periodic outputs (`n_per_out`), a PPS source (`pps`), programmable pins
//! (`pin_config` + `verify`) and `enable` — and pushes external timestamp
//! events into the registry with [`clock_event`] (Linux `ptp_clock_event`).
//! The registry owns what the Linux PTP core owns: the live pin table
//! (`ptp_set_pinfunc`), one event queue per open descriptor
//! (`ptp_open` / `ptp_read`) and the dialed frequency
//! (`ptp->dialed_frequency`, see [`ClockHandle::adjtime`]).
extern crate alloc;
use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use narf_lib::sync::{shared_arc, IrqSafeSpinLock};
use narf_lib::tcb_arena::{TcbArc, TcbDeque, TcbVec};
use narf_lib::tcb_map::TcbChunks;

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
pub const PTP_EXTTS_V1_VALID_FLAGS: u32 = PTP_ENABLE_FEATURE | PTP_RISING_EDGE | PTP_FALLING_EDGE;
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

/// `ADJ_*` mode bits (`include/uapi/linux/timex.h`) [`clock_adjtime`] reads.
pub const ADJ_OFFSET: u32 = 0x0001;
pub const ADJ_FREQUENCY: u32 = 0x0002;
pub const ADJ_SETOFFSET: u32 = 0x0100;
pub const ADJ_NANO: u32 = 0x2000;

/// The `struct __kernel_timex` fields Linux `ptp_clock_adjtime` reads and
/// writes; the caller copies the rest of the user's timex back unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhcTimex {
    pub modes: u32,
    /// `offset` (`ADJ_OFFSET`, µs, or ns with `ADJ_NANO`).
    pub offset: i64,
    /// `freq`: scaled ppm (ppm with a 16-bit fraction).
    pub freq: i64,
    /// `time.tv_sec` (`ADJ_SETOFFSET`).
    pub time_sec: i64,
    /// `time.tv_usec`: µs, or ns with `ADJ_NANO`.
    pub time_usec: i64,
}

const NSEC_PER_SEC: i64 = 1_000_000_000;
/// `KTIME_SEC_MAX` (`KTIME_MAX / NSEC_PER_SEC`).
const KTIME_SEC_MAX: i64 = i64::MAX / NSEC_PER_SEC;
/// `TIME_SETTOD_SEC_MAX` (`KTIME_SEC_MAX - TIME_UPTIME_SEC_MAX`).
const TIME_SETTOD_SEC_MAX: i64 = KTIME_SEC_MAX - 30 * 365 * 24 * 3600;

/// Linux `ptp_clock_adjtime` for a clock found by pointer: the registry
/// state of the registered clock `clock` is (an open descriptor holds a
/// [`ClockHandle`] and uses [`ClockHandle::adjtime`] instead); a clock
/// that was never registered (or is unregistered) has a fresh, zero
/// dialed frequency (`kzalloc` in `ptp_clock_register`) for this call.
pub fn clock_adjtime(clock: &dyn HardwareClock, tx: &mut PhcTimex) -> Result<(), i32> {
    let state = CLOCKS.lock().iter().flatten().find_map(|(c, state)| {
        core::ptr::addr_eq(Arc::as_ptr(c), clock as *const dyn HardwareClock).then(|| state.clone())
    });
    match state {
        Some(state) => ptp_clock_adjtime(clock, &state.dialed_frequency, tx),
        None => ptp_clock_adjtime(clock, &AtomicI64::new(0), tx),
    }
}

/// Linux `ptp_clock_adjtime` (the `posix_clock_operations.clock_adjtime`
/// of every PHC), after `pc_clock_adjtime`'s descriptor checks:
///
/// - `ADJ_SETOFFSET`: the offset (`time`, its sub-second part in µs unless
///   `ADJ_NANO`) must be below a second (-EINVAL) and leave the clock a
///   valid settod time (`timespec64_valid_settod` of now + offset,
///   -EINVAL); then `adjtime(delta)` — the clock's frequency is kept.
/// - else `ADJ_FREQUENCY`: a `freq` whose `(1 + freq) * 125` overflows,
///   or whose `scaled_ppm_to_ppb` is beyond `±max_adj`, is -ERANGE;
///   then `adjfine(freq)`, and on success `freq` becomes the dialed
///   frequency (`ptp->dialed_frequency`).
/// - else `ADJ_OFFSET`: with `adjphase`, the `s32` offset (µs scaled to
///   ns unless `ADJ_NANO`, both in `s32` arithmetic) must lie within
///   `±getmaxphase()` (-ERANGE), then `adjphase(offset)`; without it
///   -EOPNOTSUPP.
/// - else no modes: `freq` reads back the dialed frequency exactly as it
///   was last set (0 until the first successful `ADJ_FREQUENCY`).
/// - any other modes: -EOPNOTSUPP.
///
/// Other mode bits ride along unread. NARF has no virtual clocks, so the
/// free-running (-EBUSY) check never fires.
fn ptp_clock_adjtime(
    clock: &dyn HardwareClock,
    dialed_frequency: &AtomicI64,
    tx: &mut PhcTimex,
) -> Result<(), i32> {
    const EINVAL: i32 = 22;
    const ERANGE: i32 = 34;
    const EOPNOTSUPP: i32 = 95;
    if tx.modes & ADJ_SETOFFSET != 0 {
        let sec = tx.time_sec;
        let mut nsec = tx.time_usec;
        if tx.modes & ADJ_NANO == 0 {
            nsec = nsec.wrapping_mul(1000);
        }
        if nsec as u64 >= NSEC_PER_SEC as u64 {
            return Err(EINVAL);
        }
        // Make sure the offset is valid: now + offset must be a valid
        // settod time.
        let now = i128::from(clock.read_ns()?);
        let sum = now + i128::from(sec) * i128::from(NSEC_PER_SEC) + i128::from(nsec);
        if sum < 0 || sum / i128::from(NSEC_PER_SEC) >= i128::from(TIME_SETTOD_SEC_MAX) {
            return Err(EINVAL);
        }
        // ktime_set(ts.tv_sec, ts.tv_nsec).
        let delta = if sec >= KTIME_SEC_MAX {
            i64::MAX
        } else {
            sec.wrapping_mul(NSEC_PER_SEC).wrapping_add(nsec)
        };
        clock.adjust(delta, clock.frequency_ppb())
    } else if tx.modes & ADJ_FREQUENCY != 0 {
        // scaled_ppm_to_ppb() multiplies (1 + freq) by 125 in s64; reject
        // a freq large enough to overflow that, which would otherwise wrap
        // the result back into the max_adj range.
        if tx
            .freq
            .checked_add(1)
            .and_then(|v| v.checked_mul(125))
            .is_none()
        {
            return Err(ERANGE);
        }
        let ppb = scaled_ppm_to_ppb(tx.freq);
        let max_adj = i64::from(clock.max_adjust_ppb());
        if ppb > max_adj || ppb < -max_adj {
            return Err(ERANGE);
        }
        clock.adjfine(tx.freq)?;
        dialed_frequency.store(tx.freq, Ordering::Relaxed);
        Ok(())
    } else if tx.modes & ADJ_OFFSET != 0 {
        let Some(max_phase_adj) = clock.max_phase_adj() else {
            return Err(EOPNOTSUPP);
        };
        // `s32 offset = tx->offset; offset *= NSEC_PER_USEC;`
        let mut offset = tx.offset as i32;
        if tx.modes & ADJ_NANO == 0 {
            offset = offset.wrapping_mul(1000);
        }
        if offset > max_phase_adj || offset < max_phase_adj.wrapping_neg() {
            return Err(ERANGE);
        }
        clock.adjphase(offset)
    } else if tx.modes == 0 {
        tx.freq = dialed_frequency.load(Ordering::Relaxed);
        Ok(())
    } else {
        Err(EOPNOTSUPP)
    }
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

/// One open descriptor's external-timestamp queue (Linux
/// `struct timestamp_event_queue`).
#[derive(Debug)]
pub struct EventQueue {
    events: IrqSafeSpinLock<TcbDeque<ExtTsEvent>>,
    mask: IrqSafeSpinLock<[u64; (PTP_MAX_CHANNELS / 64) as usize]>,
    waker: IrqSafeSpinLock<Option<core::task::Waker>>,
    defunct: AtomicBool,
}
impl EventQueue {
    fn new() -> Self {
        Self {
            events: IrqSafeSpinLock::new(TcbDeque::new()),
            mask: IrqSafeSpinLock::new([u64::MAX; (PTP_MAX_CHANNELS / 64) as usize]),
            waker: IrqSafeSpinLock::new(None),
            defunct: AtomicBool::new(false),
        }
    }
    fn push(&self, event: ExtTsEvent) {
        let selected = {
            let mask = self.mask.lock();
            mask[(event.index / 64) as usize % mask.len()] & (1 << (event.index % 64)) != 0
        };
        if !selected {
            return;
        }
        {
            let mut q = self.events.lock();
            if q.len() >= PTP_MAX_TIMESTAMPS - 1 {
                q.pop_front();
            }
            q.push_back(event);
        }
        self.wake();
    }
    fn wake(&self) {
        let w = self.waker.lock().take();
        if let Some(w) = w {
            w.wake();
        }
    }
    /// Queued events (`queue_cnt`).
    pub fn len(&self) -> usize {
        self.events.lock().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Take up to `max` events, oldest first.
    pub fn pop(&self, max: usize) -> Vec<ExtTsEvent> {
        let mut q = self.events.lock();
        let n = q.len().min(max);
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(event) = q.pop_front() {
                out.push(event);
            }
        }
        out
    }
    /// The clock was unregistered (`ptp->defunct`): readers get -ENODEV.
    pub fn defunct(&self) -> bool {
        self.defunct.load(Ordering::Acquire)
    }
    /// Park `waker` until the next event or unregistration.
    pub fn register_waker(&self, waker: &core::task::Waker) {
        *self.waker.lock() = Some(waker.clone());
    }
    /// `PTP_MASK_CLEAR_ALL`.
    pub fn mask_clear_all(&self) {
        self.mask.lock().fill(0);
    }
    /// `PTP_MASK_EN_SINGLE`; Linux answers an out-of-range channel with
    /// -EFAULT.
    pub fn mask_enable(&self, channel: u32) -> Result<(), i32> {
        if channel >= PTP_MAX_CHANNELS {
            return Err(14);
        }
        self.mask.lock()[(channel / 64) as usize] |= 1 << (channel % 64);
        Ok(())
    }
}

#[derive(Debug)]
struct ClockState {
    pins: IrqSafeSpinLock<TcbVec<PinDesc>>,
    queues: IrqSafeSpinLock<TcbChunks<Weak<EventQueue>>>,
    /// `ptp->dialed_frequency`: the `freq` of the last successful
    /// `ADJ_FREQUENCY` (scaled ppm), 0 at registration.
    dialed_frequency: AtomicI64,
}

type Entry = (Arc<dyn HardwareClock>, TcbArc<ClockState>);
static CLOCKS: IrqSafeSpinLock<TcbVec<Option<Entry>>> = IrqSafeSpinLock::new(TcbVec::new());

/// Add a clock and return its index. Every domain reads clocks and drops what
/// [`get`] and [`open`] return, so it is shared memory
/// (`narf_lib::sync::shared_arc`).
pub fn register(clock: Arc<dyn HardwareClock>) -> u32 {
    narf_memory::debug_assert_shared(&*clock);
    let state = TcbArc::new(ClockState {
        pins: IrqSafeSpinLock::new(clock.pin_config().into_iter().collect()),
        queues: IrqSafeSpinLock::new(TcbChunks::new()),
        dialed_frequency: AtomicI64::new(0),
    });
    let mut clocks = CLOCKS.lock();
    if let Some(i) = clocks.iter().position(Option::is_none) {
        clocks[i] = Some((clock, state));
        i as u32
    } else {
        clocks.push(Some((clock, state)));
        (clocks.len() - 1) as u32
    }
}
pub fn get(index: u32) -> Option<Arc<dyn HardwareClock>> {
    CLOCKS
        .lock()
        .get(index as usize)?
        .as_ref()
        .map(|(c, _)| c.clone())
}
fn entry(index: u32) -> Option<Entry> {
    CLOCKS.lock().get(index as usize)?.clone()
}
pub fn unregister(index: u32) -> bool {
    let old = {
        let mut clocks = CLOCKS.lock();
        clocks.get_mut(index as usize).and_then(Option::take)
    };
    if let Some((_, state)) = &old {
        // No event comes any more, so nobody else needs them.
        let queues = core::mem::take(&mut *state.queues.lock());
        for q in queues.iter().filter_map(Weak::upgrade) {
            q.defunct.store(true, Ordering::Release);
            q.wake();
        }
    }
    old.is_some()
}
pub fn indices() -> Vec<u32> {
    CLOCKS
        .lock()
        .iter()
        .enumerate()
        .filter_map(|(i, c)| c.as_ref().map(|_| i as u32))
        .collect()
}

/// An open clock (Linux `struct ptp_clock` behind one descriptor): the
/// clock and the registry state it was registered with, so a descriptor
/// never follows its index to a later clock.
#[derive(Clone, Debug)]
pub struct ClockHandle {
    clock: Arc<dyn HardwareClock>,
    state: TcbArc<ClockState>,
}

/// The clock at `index` with its pin table and event queues.
pub fn open(index: u32) -> Option<ClockHandle> {
    entry(index).map(|(clock, state)| ClockHandle { clock, state })
}

/// `PTP_CLOCK_GETCAPS` for the clock at `index`.
pub fn caps(index: u32) -> Option<ClockCaps> {
    open(index).map(|h| h.caps())
}

/// Linux `ptp_open` for the clock at `index`.
pub fn subscribe(index: u32) -> Option<Arc<EventQueue>> {
    open(index).map(|h| h.subscribe())
}

/// Linux `ptp_clock_event`: an EXTTS / EXTOFF event lands on every open
/// queue whose mask selects the channel (the oldest event drops when a
/// queue is full, `enqueue_external_timestamp`); PPS events are accepted
/// but NARF has no PPS consumer. `index` is the value [`register`]
/// returned. `false` for an unregistered clock.
pub fn clock_event(index: u32, event: ClockEvent) -> bool {
    let Some(h) = open(index) else {
        return false;
    };
    let ev = match event {
        ClockEvent::ExtTs {
            index,
            timestamp_ns,
        } => ExtTsEvent {
            t: PtpTime {
                sec: (timestamp_ns / 1_000_000_000) as i64,
                nsec: (timestamp_ns % 1_000_000_000) as u32,
            },
            index,
            flags: PTP_EXTTS_EVENT_VALID,
        },
        ClockEvent::ExtOff { index, offset_ns } => ExtTsEvent {
            t: PtpTime {
                sec: offset_ns.div_euclid(1_000_000_000),
                nsec: offset_ns.rem_euclid(1_000_000_000) as u32,
            },
            index,
            flags: PTP_EXTTS_EVENT_VALID | PTP_EXT_OFFSET,
        },
        ClockEvent::Pps => return true,
    };
    let queues: TcbChunks<_> = h
        .state
        .queues
        .lock()
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    for q in queues {
        q.push(ev);
    }
    true
}

/// Linux `ptp_disable_pinfunc`.
fn disable_pinfunc(c: &dyn HardwareClock, func: u32, chan: u32) -> Result<(), i32> {
    match func {
        PTP_PF_NONE | PTP_PF_PHYSYNC => Ok(()),
        PTP_PF_EXTTS => c.enable(
            &ClockRequest::ExtTs {
                index: chan,
                flags: 0,
            },
            false,
        ),
        PTP_PF_PEROUT => c.enable(
            &ClockRequest::PerOut(PerOutRequest {
                index: chan,
                ..PerOutRequest::default()
            }),
            false,
        ),
        _ => Err(22),
    }
}

impl ClockHandle {
    pub fn clock(&self) -> &Arc<dyn HardwareClock> {
        &self.clock
    }
    /// `ptp_clock_getcaps`.
    pub fn caps(&self) -> ClockCaps {
        let max_phase_adj = self.clock.max_phase_adj();
        ClockCaps {
            max_adj: self.clock.max_adjust_ppb(),
            n_ext_ts: self.clock.n_ext_ts(),
            n_per_out: self.clock.n_per_out(),
            pps: self.clock.pps(),
            n_pins: self.state.pins.lock().len() as u32,
            adjust_phase: max_phase_adj.is_some(),
            max_phase_adj: max_phase_adj.unwrap_or(0),
        }
    }
    /// Linux `ptp_clock_adjtime` on this registered clock (see
    /// [`clock_adjtime`]'s rules): `ADJ_FREQUENCY` records the dialed
    /// frequency in the registry state, a modes-0 read returns it
    /// exactly (`ptp->dialed_frequency`), even after the clock was
    /// unregistered while this descriptor stayed open.
    pub fn adjtime(&self, tx: &mut PhcTimex) -> Result<(), i32> {
        ptp_clock_adjtime(&*self.clock, &self.state.dialed_frequency, tx)
    }
    /// Linux `ptp_open`: a fresh event queue, every channel selected.
    /// Dropping the queue unsubscribes it.
    pub fn subscribe(&self) -> Arc<EventQueue> {
        // The driver's interrupt puts the events in.
        let q = shared_arc(EventQueue::new());
        let mut queues = self.state.queues.lock();
        queues.retain(|w| w.strong_count() > 0);
        queues.push(Arc::downgrade(&q));
        q
    }
    /// Linux `ptp_extts_request` after the user copy. `v2` is
    /// `PTP_EXTTS_REQUEST2`; `rsv` its reserved words.
    pub fn extts_request(
        &self,
        v2: bool,
        index: u32,
        flags: u32,
        rsv: [u32; 2],
    ) -> Result<(), i32> {
        let c = &self.clock;
        let mut flags = flags;
        if v2 {
            flags |= PTP_STRICT_FLAGS;
            if flags & !PTP_EXTTS_VALID_FLAGS != 0 || rsv != [0, 0] {
                return Err(22);
            }
            if flags & PTP_ENABLE_FEATURE != 0 && flags & PTP_EXTTS_EDGES == 0 {
                return Err(22);
            }
        } else {
            flags &= PTP_EXTTS_V1_VALID_FLAGS;
        }
        if index >= c.n_ext_ts() {
            return Err(22);
        }
        let mut supported = c.supported_extts_flags() | PTP_ENABLE_FEATURE;
        if supported & PTP_STRICT_FLAGS == 0 {
            supported |= PTP_EXTTS_EDGES;
        }
        if flags & !supported != 0 {
            return Err(95);
        }
        c.enable(
            &ClockRequest::ExtTs { index, flags },
            flags & PTP_ENABLE_FEATURE != 0,
        )
    }
    /// Linux `ptp_perout_request` after the user copy. `rsv_nonzero` says
    /// whether the `on` / `rsv` union carried any nonzero byte.
    pub fn perout_request(
        &self,
        v2: bool,
        mut request: PerOutRequest,
        rsv_nonzero: bool,
    ) -> Result<(), i32> {
        let c = &self.clock;
        if v2 {
            if request.flags & !PTP_PEROUT_VALID_FLAGS != 0 {
                return Err(22);
            }
            if request.flags & PTP_PEROUT_DUTY_CYCLE == 0 && rsv_nonzero {
                return Err(22);
            }
            if request.flags & PTP_PEROUT_DUTY_CYCLE != 0 && request.on > request.period {
                return Err(34);
            }
            if request.flags & PTP_PEROUT_PHASE != 0 && request.start >= request.period {
                return Err(34);
            }
        } else {
            request.flags = 0;
            request.on = PtpTime::default();
        }
        if request.index >= c.n_per_out() {
            return Err(22);
        }
        if request.flags & !c.supported_perout_flags() != 0 {
            return Err(95);
        }
        let on = request.period != PtpTime::default();
        c.enable(&ClockRequest::PerOut(request), on)
    }
    /// Linux `ptp_enable_pps` (the caller checks `CAP_SYS_TIME`).
    pub fn enable_pps(&self, on: bool) -> Result<(), i32> {
        self.clock.enable(&ClockRequest::Pps, on)
    }
    /// Linux `ptp_pin_getfunc`.
    pub fn pin_get(&self, pin: u32) -> Result<PinDesc, i32> {
        self.state.pins.lock().get(pin as usize).copied().ok_or(22)
    }
    /// Linux `ptp_pin_setfunc` + `ptp_set_pinfunc`: bounds-check the pin,
    /// the function and its channel, ask `verify` (-EOPNOTSUPP when it
    /// refuses), then disable whichever pin had `(func, chan)` and whatever
    /// `pin` did before, and record the new assignment.
    pub fn pin_set(&self, pin: u32, func: u32, chan: u32) -> Result<(), i32> {
        let c = &self.clock;
        let pins = self.state.pins.lock().clone();
        let target = pins.get(pin as usize).copied().ok_or(22)?;
        let holder = pins.iter().position(|p| p.func == func && p.chan == chan);
        if holder == Some(pin as usize) {
            return Ok(());
        }
        match func {
            PTP_PF_NONE => {}
            PTP_PF_EXTTS if chan < c.n_ext_ts() => {}
            PTP_PF_PEROUT if chan < c.n_per_out() => {}
            PTP_PF_PHYSYNC if chan == 0 => {}
            _ => return Err(22),
        }
        if c.verify(pin, func, chan).is_err() {
            return Err(95);
        }
        if let Some(h) = holder {
            let _ = disable_pinfunc(c.as_ref(), func, chan);
            let mut live = self.state.pins.lock();
            live[h].func = PTP_PF_NONE;
            live[h].chan = 0;
        }
        let _ = disable_pinfunc(c.as_ref(), target.func, target.chan);
        let mut live = self.state.pins.lock();
        live[pin as usize].func = func;
        live[pin as usize].chan = chan;
        Ok(())
    }
}

mod tests {
    use super::*;
    use core::sync::atomic::AtomicU64;
    use narf_kernel_test::{kernel_test_in, TestResult};
    #[derive(Debug)]
    struct Clock(AtomicU64);
    impl HardwareClock for Clock {
        fn read_ns(&self) -> Result<u64, i32> {
            Ok(self.0.load(Ordering::Relaxed))
        }
        fn set_ns(&self, v: u64) -> Result<(), i32> {
            self.0.store(v, Ordering::Relaxed);
            Ok(())
        }
        fn adjust(&self, v: i64, _: i32) -> Result<(), i32> {
            self.0.fetch_add(v as u64, Ordering::Relaxed);
            Ok(())
        }
        fn max_adjust_ppb(&self) -> u32 {
            1000
        }
    }
    fn smoke_phc_unregister_preserves_open_reference() -> TestResult {
        let index = register(Arc::new(Clock(AtomicU64::new(100))));
        let open = get(index).unwrap();
        if !unregister(index) || get(index).is_some() {
            return TestResult::Fail("clock not withdrawn");
        }
        let replacement = register(Arc::new(Clock(AtomicU64::new(200))));
        let result = open.read_ns() == Ok(100) && get(replacement).unwrap().read_ns() == Ok(200);
        unregister(replacement);
        if result {
            TestResult::Pass
        } else {
            TestResult::Fail("old clock reference redirected to replacement")
        }
    }
    kernel_test_in!("time", smoke_phc_unregister_preserves_open_reference);

    /// A clock that records what `clock_adjtime` asked of it: the last
    /// `adjust(delta, ppb)` and `adjfine(scaled_ppm)`, `max_adj` 1000.
    #[derive(Debug)]
    struct Rec {
        ns: AtomicU64,
        ppb: core::sync::atomic::AtomicI32,
        adjusts: IrqSafeSpinLock<Vec<(i64, i32)>>,
        fines: IrqSafeSpinLock<Vec<i64>>,
    }
    impl HardwareClock for Rec {
        fn read_ns(&self) -> Result<u64, i32> {
            Ok(self.ns.load(Ordering::Relaxed))
        }
        fn set_ns(&self, v: u64) -> Result<(), i32> {
            self.ns.store(v, Ordering::Relaxed);
            Ok(())
        }
        fn adjust(&self, d: i64, p: i32) -> Result<(), i32> {
            self.adjusts.lock().push((d, p));
            self.ns.store(
                (self.ns.load(Ordering::Relaxed) as i64 + d) as u64,
                Ordering::Relaxed,
            );
            Ok(())
        }
        fn frequency_ppb(&self) -> i32 {
            self.ppb.load(Ordering::Relaxed)
        }
        fn max_adjust_ppb(&self) -> u32 {
            1000
        }
        fn adjfine(&self, scaled_ppm: i64) -> Result<(), i32> {
            self.fines.lock().push(scaled_ppm);
            self.ppb
                .store(scaled_ppm_to_ppb(scaled_ppm) as i32, Ordering::Relaxed);
            Ok(())
        }
    }

    /// Linux `ptp_clock_adjtime`, case by case, on a registered clock
    /// (the dialed frequency lives in the registry state). The boundaries
    /// are `scaled_ppm_to_ppb` (`(1 + freq) * 125 >> 13`) against
    /// `max_adj` 1000: freq 65600 → 1000, 65601 → 1001; -65536 → -1000,
    /// -65601 → -1001; `i64::MAX / 125` overflows `(1 + freq) * 125`.
    fn smoke_phc_clock_adjtime_follows_ptp_clock_adjtime() -> TestResult {
        let c = Arc::new(Rec {
            ns: AtomicU64::new(5_000_000_000),
            ppb: core::sync::atomic::AtomicI32::new(0),
            adjusts: IrqSafeSpinLock::new(Vec::new()),
            fines: IrqSafeSpinLock::new(Vec::new()),
        });
        let index = register(c.clone());
        let h = open(index).unwrap();
        let run = |modes: u32, freq: i64, sec: i64, usec: i64| {
            let mut tx = PhcTimex {
                modes,
                freq,
                time_sec: sec,
                time_usec: usec,
                ..PhcTimex::default()
            };
            (h.adjtime(&mut tx), tx.freq)
        };
        let result = (|| {
            // ADJ_FREQUENCY: adjfine(freq) within max_adj, -ERANGE beyond
            // (the driver is not called).
            if run(ADJ_FREQUENCY, 65_600, 0, 0) != (Ok(()), 65_600)
                || run(ADJ_FREQUENCY, -65_536, 0, 0).0 != Ok(())
                || *c.fines.lock() != [65_600, -65_536]
            {
                return Err("in-range ADJ_FREQUENCY did not reach adjfine");
            }
            if run(ADJ_FREQUENCY, 65_601, 0, 0).0 != Err(34)
                || run(ADJ_FREQUENCY, -65_601, 0, 0).0 != Err(34)
                || run(ADJ_FREQUENCY, i64::MAX / 125, 0, 0).0 != Err(34)
                || run(ADJ_FREQUENCY, i64::MAX, 0, 0).0 != Err(34)
                || c.fines.lock().len() != 2
            {
                return Err("ADJ_FREQUENCY beyond max_adj not -ERANGE");
            }
            // Modes without SETOFFSET / FREQUENCY / OFFSET: -EOPNOTSUPP,
            // and nothing reaches the clock. ADJ_OFFSET needs adjphase.
            for modes in [
                ADJ_NANO,
                0x1000,
                0x0010,
                0x0004,
                ADJ_OFFSET,
                ADJ_OFFSET | ADJ_NANO,
            ] {
                if run(modes, 0, 0, 0).0 != Err(95) {
                    return Err("modes-only clock_adjtime not -EOPNOTSUPP");
                }
            }
            if !c.adjusts.lock().is_empty() || c.fines.lock().len() != 2 {
                return Err("a refused mode reached the clock");
            }
            // modes 0: the last successfully dialed freq (-65536), not
            // the refused ones after it.
            if run(0, 7, 0, 0) != (Ok(()), -65_536) {
                return Err("modes-0 read wrong");
            }
            // ADJ_SETOFFSET: sub-second part < 1 s, µs unless ADJ_NANO;
            // the frequency is not touched, even with ADJ_FREQUENCY set.
            if run(ADJ_SETOFFSET, 0, 0, 1_000_000).0 != Err(22)
                || run(ADJ_SETOFFSET, 0, 0, -1).0 != Err(22)
                || run(ADJ_SETOFFSET | ADJ_NANO, 0, 0, 1_000_000_000).0 != Err(22)
            {
                return Err("ADJ_SETOFFSET sub-second bound wrong");
            }
            if run(ADJ_SETOFFSET | ADJ_FREQUENCY | 0x0010, 65_536, 1, 500).0 != Ok(())
                || run(ADJ_SETOFFSET | ADJ_NANO, 0, -2, 999_999_999).0 != Ok(())
            {
                return Err("valid ADJ_SETOFFSET refused");
            }
            if *c.adjusts.lock() != [(1_000_500_000, -1000), (-1_000_000_001, -1000)]
                || c.fines.lock().len() != 2
            {
                return Err("ADJ_SETOFFSET did not apply adjtime only");
            }
            // now (5.000499999 s) + offset must stay a valid settod time.
            let now = c.ns.load(Ordering::Relaxed) as i64;
            if now != 5_000_499_999
                || run(ADJ_SETOFFSET | ADJ_NANO, 0, -6, 0).0 != Err(22)
                || run(ADJ_SETOFFSET, 0, TIME_SETTOD_SEC_MAX, 0).0 != Err(22)
                || c.adjusts.lock().len() != 2
            {
                return Err("ADJ_SETOFFSET past a valid time not -EINVAL");
            }
            // `ptp->dialed_frequency` is the freq as set, not a ppb round
            // trip: 7 scaled ppm is 0 ppb, and reads back as 7.
            if run(ADJ_FREQUENCY, 7, 0, 0).0 != Ok(()) || run(0, 0, 0, 0) != (Ok(()), 7) {
                return Err("modes-0 read is not the exact dialed frequency");
            }
            // The handle keeps the state after unregistration; a clock
            // the registry does not know starts from 0.
            let fresh = Rec {
                ns: AtomicU64::new(0),
                ppb: core::sync::atomic::AtomicI32::new(-1000),
                adjusts: IrqSafeSpinLock::new(Vec::new()),
                fines: IrqSafeSpinLock::new(Vec::new()),
            };
            let mut tx = PhcTimex::default();
            if clock_adjtime(&fresh, &mut tx) != Ok(()) || tx.freq != 0 {
                return Err("an unregistered clock reports a dialed frequency");
            }
            let mut tx = PhcTimex::default();
            if clock_adjtime(&*c, &mut tx) != Ok(()) || tx.freq != 7 {
                return Err("clock_adjtime did not find the registered clock's state");
            }
            unregister(index);
            if run(0, 0, 0, 0) != (Ok(()), 7) {
                return Err("dialed frequency lost on unregistration");
            }
            Ok(())
        })();
        unregister(index);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("time", smoke_phc_clock_adjtime_follows_ptp_clock_adjtime);

    /// A clock with `adjphase` / `getmaxphase` (max 1000 ns), for
    /// `ADJ_OFFSET` and GETCAPS `adjust_phase` / `max_phase_adj`.
    #[derive(Debug)]
    struct Phase(IrqSafeSpinLock<Vec<i32>>);
    impl HardwareClock for Phase {
        fn read_ns(&self) -> Result<u64, i32> {
            Ok(0)
        }
        fn set_ns(&self, _: u64) -> Result<(), i32> {
            Ok(())
        }
        fn adjust(&self, _: i64, _: i32) -> Result<(), i32> {
            Ok(())
        }
        fn max_adjust_ppb(&self) -> u32 {
            1000
        }
        fn max_phase_adj(&self) -> Option<i32> {
            Some(1000)
        }
        fn adjphase(&self, phase: i32) -> Result<(), i32> {
            self.0.lock().push(phase);
            Ok(())
        }
    }

    /// Linux `ptp_clock_adjtime` `ADJ_OFFSET`: `s32 offset = tx->offset`,
    /// scaled by NSEC_PER_USEC unless `ADJ_NANO` (s32 arithmetic), refused
    /// with -ERANGE beyond `±getmaxphase()`, else `adjphase(offset)`;
    /// `ptp_clock_getcaps` reports `adjust_phase` and `max_phase_adj`. A
    /// clock without `adjphase` keeps -EOPNOTSUPP and `adjust_phase` 0.
    fn smoke_phc_adjtime_offset_reaches_adjphase() -> TestResult {
        let c = Arc::new(Phase(IrqSafeSpinLock::new(Vec::new())));
        let index = register(c.clone());
        let h = open(index).unwrap();
        let run = |modes: u32, offset: i64| {
            let mut tx = PhcTimex {
                modes,
                offset,
                ..PhcTimex::default()
            };
            h.adjtime(&mut tx)
        };
        let phase_caps = h.caps();
        let plain = register(Arc::new(Clock(AtomicU64::new(0))));
        let plain_caps = caps(plain);
        let mut tx = PhcTimex {
            modes: ADJ_OFFSET,
            offset: 1,
            ..PhcTimex::default()
        };
        let plain_offset = open(plain).unwrap().adjtime(&mut tx);
        unregister(plain);
        let result = (|| {
            if !phase_caps.adjust_phase
                || phase_caps.max_phase_adj != 1000
                || plain_caps.is_none_or(|p| p.adjust_phase || p.max_phase_adj != 0)
                || plain_offset != Err(95)
            {
                return Err("GETCAPS adjust_phase / ADJ_OFFSET without adjphase wrong");
            }
            if run(ADJ_OFFSET, 1) != Ok(())
                || run(ADJ_OFFSET, 2) != Err(34)
                || run(ADJ_OFFSET | ADJ_NANO, -1000) != Ok(())
                || run(ADJ_OFFSET | ADJ_NANO, -1001) != Err(34)
                // `s32 offset = tx->offset`: the high bits drop.
                || run(ADJ_OFFSET | ADJ_NANO, (1i64 << 32) + 5) != Ok(())
                // 4294968 µs * 1000 wraps an s32 to 704 ns.
                || run(ADJ_OFFSET, 4_294_968) != Ok(())
            {
                return Err("ADJ_OFFSET range / s32 arithmetic wrong");
            }
            if *c.0.lock() != [1000, -1000, 5, 4_294_968i32.wrapping_mul(1000)] {
                return Err("adjphase did not get the ns offset");
            }
            Ok(())
        })();
        unregister(index);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("time", smoke_phc_adjtime_offset_reaches_adjphase);

    /// Atlantic-shaped auxiliary functions (`aq_ptp_gpio_init`): two
    /// PEROUT pins locked to channels 0/1 and one EXTTS pin on channel 0;
    /// `aq_ptp_verify` refuses any other function/channel.
    #[derive(Debug)]
    struct Gpio {
        enabled: IrqSafeSpinLock<Vec<(ClockRequest, bool)>>,
        scaled: AtomicU64,
    }
    impl HardwareClock for Gpio {
        fn read_ns(&self) -> Result<u64, i32> {
            Ok(0)
        }
        fn set_ns(&self, _: u64) -> Result<(), i32> {
            Ok(())
        }
        fn adjust(&self, _: i64, _: i32) -> Result<(), i32> {
            Ok(())
        }
        fn max_adjust_ppb(&self) -> u32 {
            999_999_999
        }
        fn adjfine(&self, scaled_ppm: i64) -> Result<(), i32> {
            self.scaled.store(scaled_ppm as u64, Ordering::Relaxed);
            Ok(())
        }
        fn n_ext_ts(&self) -> u32 {
            1
        }
        fn n_per_out(&self) -> u32 {
            2
        }
        fn pin_config(&self) -> Vec<PinDesc> {
            alloc::vec![
                PinDesc::new("AQ_GPIO0", 0, PTP_PF_PEROUT, 0),
                PinDesc::new("AQ_GPIO1", 1, PTP_PF_PEROUT, 1),
                PinDesc::new("AQ_GPIO2", 2, PTP_PF_EXTTS, 0),
            ]
        }
        fn enable(&self, request: &ClockRequest, on: bool) -> Result<(), i32> {
            if let ClockRequest::PerOut(p) = request {
                if p.period.sec > 4 || p.period.sec < 0 {
                    return Err(34);
                }
            }
            self.enabled.lock().push((*request, on));
            Ok(())
        }
        fn verify(&self, pin: u32, func: u32, chan: u32) -> Result<(), i32> {
            let table = self.pin_config();
            let p = table.get(pin as usize).ok_or(22)?;
            if p.func != func || p.chan != chan {
                return Err(22);
            }
            Ok(())
        }
    }
    fn smoke_phc_aux_functions_and_events() -> TestResult {
        let clock = Arc::new(Gpio {
            enabled: IrqSafeSpinLock::new(Vec::new()),
            scaled: AtomicU64::new(0),
        });
        let index = register(clock.clone());
        let h = open(index).unwrap();
        let extts_request = |_: u32, v2, i, f, r| h.extts_request(v2, i, f, r);
        let perout_request = |_: u32, v2, rq, rsv| h.perout_request(v2, rq, rsv);
        let pin_get = |_: u32, pin| h.pin_get(pin);
        let pin_set = |_: u32, pin, f, c| h.pin_set(pin, f, c);
        let result = (|| {
            let c = caps(index).ok_or("caps missing")?;
            if c.n_ext_ts != 1 || c.n_per_out != 2 || c.n_pins != 3 || c.max_adj != 999_999_999 {
                return Err("caps wrong");
            }
            // EXTTS v2: strict, needs an edge; v1 masks the flags.
            if extts_request(index, true, 0, PTP_ENABLE_FEATURE, [0, 0]) != Err(22)
                || extts_request(index, true, 1, PTP_ENABLE_FEATURE | PTP_RISING_EDGE, [0, 0])
                    != Err(22)
                || extts_request(index, true, 0, PTP_ENABLE_FEATURE | PTP_RISING_EDGE, [0, 0])
                    != Err(95)
                || extts_request(
                    index,
                    false,
                    0,
                    PTP_ENABLE_FEATURE | PTP_RISING_EDGE | 0x80,
                    [9, 9],
                )
                .is_err()
            {
                return Err("EXTTS request rules wrong");
            }
            // PEROUT: v1 drops flags; out-of-range channel; driver -ERANGE.
            let perout = |sec| PerOutRequest {
                index: 1,
                flags: 0,
                start: PtpTime { sec: 10, nsec: 0 },
                period: PtpTime { sec, nsec: 0 },
                on: PtpTime::default(),
            };
            if perout_request(index, false, perout(1), true).is_err()
                || perout_request(
                    index,
                    false,
                    PerOutRequest {
                        index: 2,
                        ..perout(1)
                    },
                    false,
                ) != Err(22)
                || perout_request(index, false, perout(5), false) != Err(34)
                || perout_request(index, true, perout(1), true) != Err(22)
            {
                return Err("PEROUT request rules wrong");
            }
            if clock.enabled.lock().last() != Some(&(ClockRequest::PerOut(perout(1)), true)) {
                return Err("PEROUT did not reach enable");
            }
            // Pins: get, verify-locked set, and holder hand-over.
            if pin_get(index, 2).map(|p| p.func) != Ok(PTP_PF_EXTTS)
                || pin_get(index, 3) != Err(22)
                || pin_set(index, 0, PTP_PF_EXTTS, 0) != Err(95)
                || pin_set(index, 0, PTP_PF_PEROUT, 2) != Err(22)
                || pin_set(index, 0, PTP_PF_PEROUT, 0).is_err()
            {
                return Err("pin rules wrong");
            }
            // adjfine reaches the driver in scaled ppm.
            if clock.adjfine(65536).is_err() || clock.scaled.load(Ordering::Relaxed) != 65536 {
                return Err("adjfine not driver-owned");
            }
            if scaled_ppm_to_ppb(65536) != 1000 {
                return Err("scaled_ppm_to_ppb wrong");
            }
            // Events: every open queue whose mask selects the channel.
            let a = subscribe(index).ok_or("subscribe failed")?;
            let b = subscribe(index).ok_or("subscribe failed")?;
            b.mask_clear_all();
            if !clock_event(
                index,
                ClockEvent::ExtTs {
                    index: 0,
                    timestamp_ns: 5_000_000_007,
                },
            ) || a.len() != 1
                || !b.is_empty()
            {
                return Err("EXTTS event fan-out wrong");
            }
            let ev = a.pop(30);
            if ev.len() != 1
                || ev[0].t != (PtpTime { sec: 5, nsec: 7 })
                || ev[0].flags != PTP_EXTTS_EVENT_VALID
            {
                return Err("EXTTS event encoding wrong");
            }
            for i in 0..200u64 {
                clock_event(
                    index,
                    ClockEvent::ExtTs {
                        index: 0,
                        timestamp_ns: i,
                    },
                );
            }
            if a.len() != PTP_MAX_TIMESTAMPS - 1 || a.pop(1)[0].t.nsec != 73 {
                return Err("full queue did not drop the oldest");
            }
            if b.mask_enable(PTP_MAX_CHANNELS) != Err(14) {
                return Err("mask channel bound wrong");
            }
            Ok(())
        })();
        let queue = subscribe(index);
        unregister(index);
        if !queue.is_some_and(|q| q.defunct()) {
            return TestResult::Fail("unregister did not mark queues defunct");
        }
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("time", smoke_phc_aux_functions_and_events);
}
