// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `snd-dummy` as a loadable module: the reference consumer of the
//! PCM+mixer KABI (`narf_snd_card_register`, `modules/src/kabi_sound.rs`).
//!
//! Linux registers a dummy card only when the module is loaded
//! (`sound/drivers/dummy.c`); the built-in form in `narf-drivers-sound`
//! keeps the equivalent `snd_dummy.enable=1` command-line opt-in. Here
//! loading the `.ko` is the opt-in: init registers the card as a virtual
//! device (`dev == 0`, no bus function — Linux's platform device), exit
//! unregisters it by the `(card, generation)` registration returned, and
//! the loader's unload sweep retires it if exit does not. The body
//! answers every `SND_OP_*` the kernel's facade can send, which is the
//! shape the HDA/ACP body ports (#3963) follow behind real hardware.
//!
//! PCM behaviour is the built-in dummy's: no DMA, no sample storage.
//! The pointer is a pure function of elapsed monotonic time at the
//! configured rate (fractional-frame exact), playback writes are
//! discarded, capture reads silence, `prepare` rewinds, stop/pause
//! freeze, start resumes. Caps are the built-in's disclosed subset of
//! Linux's model: S16_LE, 44.1/48 kHz, mono/stereo, buffer at most
//! 64 KiB, period at least 64 bytes, 1..=1024 periods, one substream
//! per direction, no mixer controls, no MIDI.
//!
//! Generation identity, module side: every open mints a fresh stream id
//! from a monotonic counter and the slot remembers it. An op naming a
//! stale id — a lease from a closed substream racing its successor —
//! is refused (`-EBADF`) and never touches the successor's state, the
//! fleet's answer to the flag-only-stop defect class. Kernel side, the
//! registration generation does the same for the card itself.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

// The op body below is consumed only by the module build (the `.ko`
// registration path) and the host tests; the built-in form registers
// nothing (see `do_register`), so the body is cfg-gated to those two
// configs rather than compiled dead under `builtin`.
#[cfg(any(feature = "module", test))]
use alloc::string::String;
#[cfg(any(feature = "module", test))]
use alloc::vec::Vec;

use narf_driver_macros::narf_driver;

/// The op-channel plumbing `kabi_sound_abi.rs` mounts against
/// (`super::abi`): the same `Pod` / `Reader` / `Writer` records
/// `modules/src/kabi_ctl_abi.rs` defines kernel-side. That file also
/// encodes the ethtool/hwmon type universe (`super::nic` / `super::rss`),
/// which a sound-only module must not mirror, so the plumbing half is
/// restated here and the sound records themselves are compiled from the
/// kernel's own source below — the two sides cannot drift on a record
/// layout, and a `CTL_ABI_VERSION` drift is `-EPROTO` at registration,
/// never a silent misread.
#[allow(dead_code)] // registration constants are module-build only
mod abi {
    use alloc::vec::Vec;
    use core::mem::size_of;

    /// Must equal `kabi_ctl_abi::CTL_ABI_VERSION` kernel-side.
    pub const CTL_ABI_VERSION: u32 = 2;
    pub const EINVAL: i32 = -22;
    pub const ENOBUFS: i32 = -105;
    pub const EOPNOTSUPP: i32 = -95;

    /// A `#[repr(C)]` record that crosses as bytes.
    ///
    /// # Safety
    /// The type has no padding (every byte is initialised) and every
    /// byte pattern is a valid value.
    pub unsafe trait Pod: Copy + Default + 'static {}

    pub fn bytes_of<T: Pod>(v: &T) -> &[u8] {
        // SAFETY: `Pod` has no padding, so all `size_of::<T>()` bytes
        // are initialised; the slice borrows `v`.
        unsafe { core::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) }
    }

    pub fn read_pod<T: Pod>(b: &[u8]) -> Option<T> {
        if b.len() < size_of::<T>() {
            return None;
        }
        // SAFETY: in bounds, and any bit pattern is a valid `T` (`Pod`).
        Some(unsafe { core::ptr::read_unaligned(b.as_ptr() as *const T) })
    }

    #[derive(Debug, Default)]
    pub struct Writer {
        pub buf: Vec<u8>,
    }

    impl Writer {
        pub fn new() -> Self {
            Self { buf: Vec::new() }
        }
        pub fn pod<T: Pod>(&mut self, v: &T) -> &mut Self {
            self.buf.extend_from_slice(bytes_of(v));
            self
        }
        pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
            self.buf.extend_from_slice(b);
            self
        }
        pub fn finish(self) -> Vec<u8> {
            self.buf
        }
    }

    #[derive(Debug)]
    pub struct Reader<'a> {
        b: &'a [u8],
        off: usize,
    }

    impl<'a> Reader<'a> {
        pub fn new(b: &'a [u8]) -> Self {
            Self { b, off: 0 }
        }
        pub fn pod<T: Pod>(&mut self) -> Option<T> {
            let v = read_pod::<T>(self.b.get(self.off..)?)?;
            self.off += size_of::<T>();
            Some(v)
        }
        pub fn rest(&mut self) -> &'a [u8] {
            let s = self.b.get(self.off..).unwrap_or(&[]);
            self.off = self.b.len();
            s
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct CU32 {
        pub v: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct CU64 {
        pub v: u64,
    }

    // SAFETY: single integer field, no padding.
    unsafe impl Pod for CU32 {}
    // SAFETY: single integer field, no padding.
    unsafe impl Pod for CU64 {}
    const _: () = assert!(core::mem::size_of::<CU32>() == 4);
    const _: () = assert!(core::mem::size_of::<CU64>() == 8);
}

/// The sound records, compiled from the kernel's own source.
#[path = "../../../../modules/src/kabi_sound_abi.rs"]
mod snd_abi;

#[cfg(any(feature = "module", test))]
use snd_abi::{CSndCaps, CSndParams, CSndReadReq, CSndStream};

#[cfg(any(feature = "module", test))]
const EBADF: i32 = -9;
#[cfg(any(feature = "module", test))]
const EBUSY: i32 = -16;
#[cfg(any(feature = "module", test))]
const ENODEV: i32 = -19;
#[cfg(any(feature = "module", test))]
const EINVAL: i32 = -22;

/// Linux `MAX_BUFFER_SIZE`.
#[cfg(any(feature = "module", test))]
const MAX_BUFFER_BYTES: u32 = 64 * 1024;
/// Linux `MIN_PERIOD_SIZE`, in bytes.
#[cfg(any(feature = "module", test))]
const MIN_PERIOD_BYTES: u32 = 64;
/// Linux `USE_PERIODS_MAX`.
#[cfg(any(feature = "module", test))]
const MAX_PERIODS: u32 = 1024;

/// One direction's caps, identical to the built-in dummy's: S16_LE
/// (format bit 0), 44.1/48 kHz (rate bits 0/1), mono/stereo (channel
/// bits 0/1). The period floor is `MIN_PERIOD_SIZE` in bytes at the
/// smallest frame (mono S16), as built-in; configure enforces the byte
/// form per channel count.
#[cfg(any(feature = "module", test))]
fn caps() -> CSndCaps {
    CSndCaps {
        format_mask: 1 << snd_abi::SND_FORMAT_S16LE,
        rate_mask: 0b000011,
        channel_mask: 0b00011,
        period_frames_min: MIN_PERIOD_BYTES / 2,
        period_frames_max: MAX_BUFFER_BYTES / 2,
        periods_min: 1,
        periods_max: MAX_PERIODS,
        buffer_bytes_min: MIN_PERIOD_BYTES,
        buffer_bytes_max: MAX_BUFFER_BYTES,
        period_byte_alignment: 1,
        batch: 0,
        _pad: [0; 3],
    }
}

#[cfg(any(feature = "module", test))]
fn default_params() -> CSndParams {
    CSndParams {
        format: snd_abi::SND_FORMAT_S16LE,
        rate_hz: 48_000,
        channels: 2,
        period_size: 1024,
        periods: 4,
    }
}

/// The card's static half (Linux `snd_card_new(driver="Dummy", …)` plus
/// one PCM with playback and capture, as the built-in registers).
#[cfg(any(feature = "module", test))]
fn card_info() -> snd_abi::SndCardInfo {
    snd_abi::SndCardInfo {
        driver: String::from("Dummy"),
        id: String::from("Dummy"),
        name: String::from("Dummy"),
        long_name: String::from("Dummy 1"),
        mixer_name: String::new(),
        components: String::new(),
        playback_count: 1,
        capture_count: 1,
        playback_caps: caps(),
        capture_caps: caps(),
        playback_default: default_params(),
        capture_default: default_params(),
        noninterleaved: false,
        controls: Vec::new(),
        pcm_devices: Vec::new(),
        control_wires: Vec::new(),
    }
}

/// One open substream: a timer, not a DMA engine (the built-in
/// `DummyStream`, over plain codes).
#[cfg(any(feature = "module", test))]
#[derive(Clone, Copy, Debug)]
struct Stream {
    /// The generation-stamped id minted at open; ops must name it.
    id: u32,
    capture: bool,
    params: Option<CSndParams>,
    prepared: bool,
    running_since_ns: Option<u64>,
    base_frames: u64,
}

#[cfg(any(feature = "module", test))]
impl Stream {
    fn pointer_at(&self, now_ns: u64) -> u64 {
        let Some(params) = self.params else {
            return 0;
        };
        let mut frames = self.base_frames;
        if let Some(since) = self.running_since_ns {
            let elapsed = now_ns.saturating_sub(since) as u128;
            frames += (elapsed * u128::from(params.rate_hz) / 1_000_000_000) as u64;
        }
        frames
    }

    fn freeze(&mut self, now_ns: u64) {
        self.base_frames = self.pointer_at(now_ns);
        self.running_since_ns = None;
    }

    fn configure(&mut self, params: CSndParams) -> Result<(), i32> {
        let caps = caps();
        let frame_bytes = params.channels * 2; // S16_LE
        let period_bytes = params.period_size.saturating_mul(frame_bytes);
        let buffer_bytes = period_bytes.saturating_mul(params.periods);
        if params.format != snd_abi::SND_FORMAT_S16LE
            || !snd_abi::SND_RATES_HZ[..2].contains(&params.rate_hz)
            || !matches!(params.channels, 1 | 2)
            || params.period_size < caps.period_frames_min
            || params.period_size > caps.period_frames_max
            || !(1..=MAX_PERIODS).contains(&params.periods)
            || period_bytes < MIN_PERIOD_BYTES
            || buffer_bytes > MAX_BUFFER_BYTES
        {
            return Err(EINVAL);
        }
        self.params = Some(params);
        self.prepared = false;
        self.running_since_ns = None;
        self.base_frames = 0;
        Ok(())
    }

    fn start(&mut self, now_ns: u64) -> Result<(), i32> {
        if !self.prepared {
            return Err(EINVAL);
        }
        if self.running_since_ns.is_none() {
            self.running_since_ns = Some(now_ns);
        }
        Ok(())
    }
}

/// The card body: one claimable substream per direction.
#[cfg(any(feature = "module", test))]
#[derive(Debug)]
struct Dummy {
    slots: [Option<Stream>; 2],
    /// Monotonic stream-id mint; never reused within the load, so a
    /// stale id cannot alias a successor.
    next_id: u32,
}

#[cfg(any(feature = "module", test))]
impl Dummy {
    const fn new() -> Self {
        Self {
            slots: [None, None],
            next_id: 1,
        }
    }

    fn stream_mut(&mut self, id: u32) -> Result<&mut Stream, i32> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|s| s.id == id)
            .ok_or(EBADF)
    }

    /// Answer one `SND_OP_*` call. `now_ns` is the monotonic clock,
    /// injected so the body is host-testable without the KABI.
    fn handle(&mut self, op: u32, req: &[u8], now_ns: u64) -> Result<Vec<u8>, i32> {
        match op {
            snd_abi::SND_OP_OPEN => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                if head.device != 0 {
                    return Err(ENODEV);
                }
                let capture = head.capture != 0;
                let slot = &mut self.slots[capture as usize];
                if slot.is_some() {
                    return Err(EBUSY);
                }
                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1).max(1);
                *slot = Some(Stream {
                    id,
                    capture,
                    params: None,
                    prepared: false,
                    running_since_ns: None,
                    base_frames: 0,
                });
                Ok(abi::bytes_of(&abi::CU32 { v: id }).to_vec())
            }
            snd_abi::SND_OP_CLOSE => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                let slot = self
                    .slots
                    .iter_mut()
                    .find(|s| s.is_some_and(|s| s.id == head.stream))
                    .ok_or(EBADF)?;
                *slot = None;
                Ok(Vec::new())
            }
            snd_abi::SND_OP_CONFIGURE => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                let params: CSndParams = abi::read_pod(
                    req.get(core::mem::size_of::<CSndStream>()..)
                        .ok_or(EINVAL)?,
                )
                .ok_or(EINVAL)?;
                self.stream_mut(head.stream)?.configure(params)?;
                Ok(Vec::new())
            }
            snd_abi::SND_OP_PREPARE => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                let s = self.stream_mut(head.stream)?;
                if s.params.is_none() {
                    return Err(EINVAL);
                }
                // Linux dummy_pcm_prepare rewinds the timer position.
                s.base_frames = 0;
                s.running_since_ns = None;
                s.prepared = true;
                Ok(Vec::new())
            }
            snd_abi::SND_OP_START => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                self.stream_mut(head.stream)?.start(now_ns)?;
                Ok(Vec::new())
            }
            snd_abi::SND_OP_STOP | snd_abi::SND_OP_RESET => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                let s = self.stream_mut(head.stream)?;
                if op == snd_abi::SND_OP_STOP {
                    s.freeze(now_ns);
                }
                // RESET discards queued frames; a timer queues none and
                // keeps its position, so there is nothing to do.
                Ok(Vec::new())
            }
            snd_abi::SND_OP_DRAIN => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                self.stream_mut(head.stream)?;
                // Nothing is queued in the device: the core's drain
                // wait observes the pointer advancing, exactly as the
                // built-in dummy's drain leaves it running.
                Ok(Vec::new())
            }
            snd_abi::SND_OP_PAUSE => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                let s = self.stream_mut(head.stream)?;
                if head.arg != 0 {
                    s.freeze(now_ns);
                    Ok(Vec::new())
                } else {
                    s.start(now_ns)?;
                    Ok(Vec::new())
                }
            }
            snd_abi::SND_OP_FREE_RUNNING => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                self.stream_mut(head.stream)?;
                // The pointer is time; it free-runs by construction and
                // underruns are the core's avail arithmetic, so the
                // policy flag has no device state to change.
                Ok(Vec::new())
            }
            snd_abi::SND_OP_POINTER => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                let frames = self.stream_mut(head.stream)?.pointer_at(now_ns);
                Ok(abi::bytes_of(&abi::CU64 { v: frames }).to_vec())
            }
            snd_abi::SND_OP_WRITE => {
                let head: CSndStream = abi::read_pod(req).ok_or(EINVAL)?;
                let s = self.stream_mut(head.stream)?;
                if s.capture {
                    return Err(EINVAL);
                }
                // /dev/null: every byte is consumed; the pointer paces
                // the writer through the core's avail.
                let taken = req.len().saturating_sub(core::mem::size_of::<CSndStream>());
                Ok(abi::bytes_of(&abi::CU32 { v: taken as u32 }).to_vec())
            }
            snd_abi::SND_OP_READ => {
                let head: CSndReadReq = abi::read_pod(req).ok_or(EINVAL)?;
                let s = self.stream_mut(head.stream)?;
                if !s.capture {
                    return Err(EINVAL);
                }
                // Silence, at whatever rate the pointer advances.
                Ok(alloc::vec![0u8; head.len as usize])
            }
            snd_abi::SND_OP_OVERWRITE => {
                // Refreshing submitted playback is meaningless for a
                // sink that stores nothing; refuse rather than pretend
                // the bytes landed somewhere.
                Err(abi::EOPNOTSUPP)
            }
            snd_abi::SND_OP_GET_CONTROL
            | snd_abi::SND_OP_SET_CONTROL
            | snd_abi::SND_OP_CONTROL_TLV => {
                // The dummy registers no mixer controls (as built-in).
                Err(-2) // -ENOENT: no such control
            }
            _ => Err(abi::EOPNOTSUPP),
        }
    }
}

narf_driver! {
    name: "snd-dummy",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Dummy soundcard (/dev/null) over the PCM+mixer KABI",
        target_domain: "scratch",
        required_caps: "BusDevice:Write",
    },
    register: do_register => i32,
    exit: do_exit,
}

/// Built-in: nothing to register — the built-in dummy lives in
/// `narf-drivers-sound` behind its command-line opt-in, and this crate
/// is not linked by any facade. The op body above is cfg-gated to the
/// module build and the host tests, so the `.ko` logic stays
/// host-checked without compiling dead under `builtin`. There is no
/// built-in `do_exit`: the macro references the `exit:` hook only in
/// its module glue.
#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    0
}

/// The loadable-module registration path.
#[cfg(feature = "module")]
mod module_path {
    use super::{abi, card_info, Dummy};
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use narf_module_rt::sync::SpinLock;

    static BODY: SpinLock<Dummy> = SpinLock::new(Dummy::new());
    /// The live registration `(card, generation)`; generation 0 = none.
    static CARD: AtomicU32 = AtomicU32::new(0);
    static GENERATION: AtomicU64 = AtomicU64::new(0);

    unsafe extern "C" {
        fn narf_monotonic_ns() -> u64;
        fn narf_snd_card_register(
            dev: u64,
            info: *const u8,
            len: usize,
            version: u32,
            callback: usize,
            cookie: u64,
            out_card: *mut u32,
            out_generation: *mut u64,
        ) -> i32;
        fn narf_snd_card_unregister(dev: u64, card: u32, generation: u64) -> i32;
    }

    extern "C" fn card_ops(
        _cookie: u64,
        op: u32,
        req: *const u8,
        req_len: usize,
        reply: *mut u8,
        reply_cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        // SAFETY: the kernel lends `req_len` readable bytes for the call.
        let req: &[u8] = if req.is_null() || req_len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(req, req_len) }
        };
        // SAFETY: KABI export, no arguments.
        let now_ns = unsafe { narf_monotonic_ns() };
        let bytes: Vec<u8> = match BODY.lock().handle(op, req, now_ns) {
            Ok(b) => b,
            Err(e) => return e,
        };
        if out_len.is_null() {
            return abi::EINVAL;
        }
        // SAFETY: the kernel passes a writable length.
        unsafe { out_len.write(bytes.len()) };
        if bytes.len() > reply_cap {
            return abi::ENOBUFS;
        }
        if !bytes.is_empty() {
            if reply.is_null() {
                return abi::EINVAL;
            }
            // SAFETY: the kernel lends `reply_cap >= bytes.len()` bytes.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), reply, bytes.len()) };
        }
        0
    }

    pub fn register() -> i32 {
        if GENERATION.load(Ordering::Acquire) != 0 {
            return 0;
        }
        let encoded = super::snd_abi::encode_card(&card_info());
        let mut card = 0u32;
        let mut generation = 0u64;
        // SAFETY: `encoded` names readable bytes for the call; the out
        // pointers name writable locals; `card_ops` stays mapped until
        // exit/unload retires the registration.
        let rc = unsafe {
            narf_snd_card_register(
                0, // virtual device: no bus function (platform device)
                encoded.as_ptr(),
                encoded.len(),
                abi::CTL_ABI_VERSION,
                card_ops as usize,
                0,
                &mut card,
                &mut generation,
            )
        };
        if rc == 0 {
            CARD.store(card, Ordering::Release);
            GENERATION.store(generation, Ordering::Release);
        }
        rc
    }

    pub fn exit() {
        let generation = GENERATION.swap(0, Ordering::AcqRel);
        if generation != 0 {
            // SAFETY: names this load's own registration; a stale
            // generation would be -ENOENT and touch no successor.
            unsafe {
                narf_snd_card_unregister(0, CARD.load(Ordering::Acquire), generation);
            }
        }
    }
}

#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_path::register()
}

#[cfg(feature = "module")]
fn do_exit() {
    module_path::exit();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(d: &mut Dummy, capture: bool) -> u32 {
        let req = CSndStream {
            stream: 0,
            capture: u32::from(capture),
            device: 0,
            arg: 0,
        };
        let reply = d
            .handle(snd_abi::SND_OP_OPEN, abi::bytes_of(&req), 0)
            .expect("open");
        abi::read_pod::<abi::CU32>(&reply).expect("id").v
    }

    fn op(d: &mut Dummy, op: u32, stream: u32, arg: u32, now: u64) -> Result<Vec<u8>, i32> {
        let req = CSndStream {
            stream,
            capture: 0,
            device: 0,
            arg,
        };
        d.handle(op, abi::bytes_of(&req), now)
    }

    #[test]
    fn timer_pointer_and_generation_identity() {
        let mut d = Dummy::new();
        let id = open(&mut d, false);
        // One substream per direction; the other direction is free.
        let req = CSndStream {
            stream: 0,
            capture: 0,
            device: 0,
            arg: 0,
        };
        assert_eq!(
            d.handle(snd_abi::SND_OP_OPEN, abi::bytes_of(&req), 0),
            Err(EBUSY)
        );
        let capture = open(&mut d, true);

        let mut req = abi::bytes_of(&CSndStream {
            stream: id,
            capture: 0,
            device: 0,
            arg: 0,
        })
        .to_vec();
        req.extend_from_slice(abi::bytes_of(&default_params()));
        d.handle(snd_abi::SND_OP_CONFIGURE, &req, 0)
            .expect("configure");
        op(&mut d, snd_abi::SND_OP_PREPARE, id, 0, 0).expect("prepare");
        // Start at t=1s; the injected clock is `now_ns`.
        op(&mut d, snd_abi::SND_OP_START, id, 0, 1_000_000_000).expect("start");
        // 10 ms at 48 kHz = 480 frames, fractional-frame exact.
        let reply = op(&mut d, snd_abi::SND_OP_POINTER, id, 0, 1_010_000_000).expect("pointer");
        assert_eq!(abi::read_pod::<abi::CU64>(&reply).expect("frames").v, 480);
        // Write is discarded whole; capture reads silence.
        let mut w = abi::bytes_of(&CSndStream {
            stream: id,
            capture: 0,
            device: 0,
            arg: 0,
        })
        .to_vec();
        w.extend_from_slice(&[0xabu8; 4096]);
        let reply = d.handle(snd_abi::SND_OP_WRITE, &w, 0).expect("write");
        assert_eq!(abi::read_pod::<abi::CU32>(&reply).expect("taken").v, 4096);
        let read_req = CSndReadReq {
            stream: capture,
            len: 128,
        };
        let silence = d
            .handle(snd_abi::SND_OP_READ, abi::bytes_of(&read_req), 0)
            .expect("read");
        assert_eq!(silence, alloc::vec![0u8; 128]);

        // Close + reopen mints a new id; the stale id refuses everywhere
        // and cannot stop or close its successor.
        op(&mut d, snd_abi::SND_OP_CLOSE, id, 0, 0).expect("close");
        let successor = open(&mut d, false);
        assert_ne!(successor, id);
        assert_eq!(op(&mut d, snd_abi::SND_OP_STOP, id, 0, 0), Err(EBADF));
        assert_eq!(op(&mut d, snd_abi::SND_OP_CLOSE, id, 0, 0), Err(EBADF));
        op(&mut d, snd_abi::SND_OP_CLOSE, successor, 0, 0).expect("successor still open");
    }

    #[test]
    fn geometry_and_caps_refuse_out_of_range() {
        let mut d = Dummy::new();
        let id = open(&mut d, false);
        for bad in [
            CSndParams {
                periods: MAX_PERIODS + 1,
                ..default_params()
            },
            CSndParams {
                period_size: 8,
                ..default_params()
            },
            CSndParams {
                rate_hz: 96_000,
                ..default_params()
            },
            CSndParams {
                channels: 8,
                ..default_params()
            },
        ] {
            let mut req = abi::bytes_of(&CSndStream {
                stream: id,
                capture: 0,
                device: 0,
                arg: 0,
            })
            .to_vec();
            req.extend_from_slice(abi::bytes_of(&bad));
            assert_eq!(
                d.handle(snd_abi::SND_OP_CONFIGURE, &req, 0),
                Err(EINVAL),
                "{bad:?}"
            );
        }
        // The registration encoding round-trips through the kernel's
        // own decoder (same shared source).
        let info = card_info();
        assert_eq!(
            snd_abi::decode_card(&snd_abi::encode_card(&info)),
            Some(info)
        );
    }
}
