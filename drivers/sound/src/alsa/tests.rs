// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Regression oracles: /usr/src/linux/sound/core/{pcm_native,pcm_lib,control}.c
//! and include/uapi/asm-generic/{errno-base,errno}.h. Exercise actual FileOps
//! dispatch and dedicated mmap pages, not just structure serialization.
use super::*;
use crate::{format::*, hardware::*, mixer::*, SoundError};
use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use narf_filesystem::{FileOps, FsFuture, POLL_ERR, POLL_IN, POLL_NVAL, POLL_OUT};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

struct Memory {
    bytes: IrqSafeSpinLock<Vec<u8>>,
    files: IrqSafeSpinLock<Vec<TcbArc<dyn FileOps>>>,
    read_only: AtomicU64,
    /// The file was opened without O_NONBLOCK.
    blocking: AtomicBool,
}
impl Memory {
    fn new() -> Self {
        Self {
            bytes: IrqSafeSpinLock::new(alloc::vec![0;65536]),
            files: IrqSafeSpinLock::new(Vec::new()),
            read_only: AtomicU64::new(0),
            blocking: AtomicBool::new(false),
        }
    }
    fn put(&self, at: usize, b: &[u8]) {
        self.bytes.lock()[at..at + b.len()].copy_from_slice(b);
    }
    fn word(&self, at: usize) -> u64 {
        get64(&self.bytes.lock(), at)
    }
}
impl IoctlContext for Memory {
    fn file(&self, fd: i32) -> Result<TcbArc<dyn FileOps>, FsError> {
        self.files
            .lock()
            .get(fd as usize)
            .cloned()
            .ok_or(FsError::BadFd)
    }
    fn process_id(&self) -> u32 {
        42
    }
    fn read(&self, a: u64, b: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let data = self.bytes.lock();
        let a = usize::try_from(a).map_err(|_| FsError::BadAddress)?;
        if a == 0 {
            return Err(FsError::BadAddress);
        }
        let end = a.checked_add(b.len()).ok_or(FsError::BadAddress)?;
        b.copy_from_slice(data.get(a..end).ok_or(FsError::BadAddress)?);
        Ok(())
    }
    fn write(&self, a: u64, b: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        if self.read_only.load(Ordering::Acquire) == a {
            return Err(FsError::BadAddress);
        }
        let mut data = self.bytes.lock();
        let a = usize::try_from(a).map_err(|_| FsError::BadAddress)?;
        if a == 0 {
            return Err(FsError::BadAddress);
        }
        let end = a.checked_add(b.len()).ok_or(FsError::BadAddress)?;
        data.get_mut(a..end)
            .ok_or(FsError::BadAddress)?
            .copy_from_slice(b);
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        !self.blocking.load(Ordering::Acquire)
    }
}
#[derive(Debug)]
struct Backend {
    claimed: [AtomicBool; 2],
    position: [AtomicU64; 2],
    written: AtomicU64,
    volume: AtomicI32,
    paused: [AtomicBool; 2],
    fail_start: AtomicBool,
    batch: AtomicBool,
    interleaved_only: AtomicBool,
    eight_bit: AtomicBool,
    /// The default parameters are none that it takes.
    odd_default: AtomicBool,
    configured: AtomicU64,
    samples: IrqSafeSpinLock<Vec<u8>>,
}
impl Default for Backend {
    fn default() -> Self {
        Self {
            claimed: core::array::from_fn(|_| AtomicBool::new(false)),
            position: core::array::from_fn(|_| AtomicU64::new(0)),
            written: AtomicU64::new(0),
            volume: AtomicI32::new(0),
            paused: core::array::from_fn(|_| AtomicBool::new(false)),
            fail_start: AtomicBool::new(false),
            batch: AtomicBool::new(false),
            interleaved_only: AtomicBool::new(false),
            eight_bit: AtomicBool::new(false),
            odd_default: AtomicBool::new(false),
            configured: AtomicU64::new(0),
            samples: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}
#[derive(Debug)]
struct Device(Arc<Backend>);
#[derive(Debug)]
struct Stream {
    backend: Arc<Backend>,
    capture: bool,
    params: HwParams,
    application: u64,
}
fn defaults() -> HwParams {
    HwParams {
        format: SampleFormat::S16LE,
        rate: SampleRate::R48000,
        channels: ChannelCount::Stereo,
        period_size: 64,
        periods: 4,
    }
}
impl Backend {
    /// A frame is four bytes either way.
    fn params(&self) -> HwParams {
        if self.eight_bit.load(Ordering::Acquire) {
            HwParams {
                format: SampleFormat::U8,
                channels: ChannelCount::Quad,
                ..defaults()
            }
        } else {
            defaults()
        }
    }
}
impl PcmDevice for Device {
    fn default_params(&self, _: bool) -> HwParams {
        let mut p = self.0.params();
        if self.0.odd_default.load(Ordering::Acquire) {
            p.rate = SampleRate::R96000;
        }
        p
    }
    fn capabilities(&self, _: bool) -> PcmCapabilities {
        let mut caps = PcmCapabilities::fixed(self.0.params());
        caps.batch = self.0.batch.load(Ordering::Acquire);
        caps
    }
    fn noninterleaved(&self) -> bool {
        !self.0.interleaved_only.load(Ordering::Acquire)
    }
    fn open(&self, capture: bool, _: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        if self.0.claimed[usize::from(capture)].swap(true, Ordering::AcqRel) {
            return Err(SoundError::DeviceBusy);
        }
        Ok(Box::new(Stream {
            backend: self.0.clone(),
            capture,
            params: self.0.params(),
            application: 0,
        }))
    }
    fn controls(&self) -> Vec<ControlId> {
        alloc::vec![ControlId {
            index: 0,
            kind: ControlKind::MasterVolume
        }]
    }
    fn get_control(&self, _: ControlId) -> Result<ControlValue, SoundError> {
        let v = self.0.volume.load(Ordering::Acquire);
        Ok(ControlValue::Integer { left: v, right: v })
    }
    fn set_control(&self, _: ControlId, v: ControlValue) -> Result<(), SoundError> {
        match v {
            ControlValue::Integer { left, right } if left == right && (0..=87).contains(&left) => {
                self.0.volume.store(left, Ordering::Release);
                Ok(())
            }
            _ => Err(SoundError::OutOfRange),
        }
    }
}
impl PcmHardware for Stream {
    fn configure(&mut self, p: HwParams) -> Result<(), SoundError> {
        if p != self.backend.params() {
            return Err(SoundError::InvalidParams);
        }
        self.backend.configured.fetch_add(1, Ordering::AcqRel);
        self.params = p;
        Ok(())
    }
    fn prepare(&mut self) -> Result<(), SoundError> {
        self.application = 0;
        self.backend.position[usize::from(self.capture)].store(0, Ordering::Release);
        Ok(())
    }
    fn start(&mut self) -> Result<(), SoundError> {
        if self.backend.fail_start.load(Ordering::Acquire) {
            return Err(SoundError::BadState);
        }
        Ok(())
    }
    fn stop(&mut self) -> Result<(), SoundError> {
        Ok(())
    }
    fn reset(&mut self) -> Result<(), SoundError> {
        self.application = self.pointer();
        Ok(())
    }
    fn pause(&mut self, paused: bool) -> Result<(), SoundError> {
        self.backend.paused[usize::from(self.capture)].store(paused, Ordering::Release);
        Ok(())
    }
    fn overwrite(&mut self, frame: u64, b: &[u8]) -> Result<(), SoundError> {
        let mut samples = self.backend.samples.lock();
        samples.resize(1024, 0);
        for (i, byte) in b.iter().enumerate() {
            samples[(frame as usize * 4 + i) % 1024] = *byte;
        }
        Ok(())
    }
    fn pointer(&self) -> u64 {
        self.backend.position[usize::from(self.capture)].load(Ordering::Acquire)
    }
    fn write(&mut self, b: &[u8]) -> Result<usize, SoundError> {
        self.application = self.application.max(self.pointer());
        let n = b
            .len()
            .min((256 - (self.application - self.pointer()).min(256)) as usize * 4);
        self.overwrite(self.application, &b[..n])?;
        self.application += (n / 4) as u64;
        self.backend.written.fetch_add(n as u64, Ordering::AcqRel);
        Ok(n)
    }
    fn read(&mut self, b: &mut [u8]) -> Result<usize, SoundError> {
        let n = b
            .len()
            .min(self.pointer().saturating_sub(self.application) as usize * 4);
        b[..n].fill(0x5a);
        self.application += (n / 4) as u64;
        Ok(n)
    }
    fn drain(&mut self) -> Result<(), SoundError> {
        Ok(())
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.backend.claimed[usize::from(self.capture)].store(false, Ordering::Release);
    }
}
struct Fixture {
    card: u32,
    backend: Arc<Backend>,
}
impl Fixture {
    fn new() -> Self {
        let backend = Arc::new(Backend::default());
        let card = crate::register_hardware_card(
            crate::CardInfo {
                index: 0,
                driver: "alsa-test",
                id: "ALSA",
                name: "ALSA ABI test",
                playback_count: 1,
                capture_count: 1,
            },
            Arc::new(Device(backend.clone())),
        );
        Self { card, backend }
    }
    fn pcm(&self, capture: bool) -> TcbArc<dyn FileOps> {
        let node: TcbArc<dyn FileOps> = if capture {
            TcbArc::new(crate::devfs_bridge::SoundPcmCaptureFile::new(self.card, 0))
        } else {
            TcbArc::new(crate::devfs_bridge::SoundPcmPlaybackFile::new(self.card, 0))
        };
        node.open_instance_checked(!capture).unwrap().unwrap()
    }
    fn control(&self) -> TcbArc<dyn FileOps> {
        crate::devfs_bridge::SoundControlFile::new(self.card)
            .open_instance_checked(true)
            .unwrap()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        crate::unregister_hardware_card(self.card);
    }
}
fn run<T>(f: FsFuture<'_, T>) -> Result<T, FsError> {
    crate::tests_support::poll_once(f)
}
fn ioctl(
    f: &dyn FileOps,
    m: &Memory,
    nr: u8,
    dir: u32,
    size: u32,
    arg: u64,
) -> Result<u64, FsError> {
    run(f.ioctl_user(command(b'A', nr, dir, size), arg, m))
}
fn any_params(access: u32) -> Vec<u8> {
    let mut b = alloc::vec![0;608];
    put32(&mut b, 4, 1 << access);
    b[36..100].fill(255);
    for i in 0..12 {
        put32(&mut b, 264 + i * 12, u32::MAX);
    }
    put32(&mut b, 512, u32::MAX);
    b
}
fn configure(f: &dyn FileOps, m: &Memory, access: u32) -> Result<(), FsError> {
    m.put(128, &any_params(access));
    ioctl(f, m, 0x11, 3, 608, 128)?;
    ioctl(f, m, 0x40, 0, 0, 0)?;
    Ok(())
}
macro_rules! test {
    ($name:ident,$body:block) => {
        fn $name() -> TestResult {
            $body;
            TestResult::Pass
        }
        kernel_test_in!("drivers/sound/alsa", $name);
    };
}

// Block-granular pointers (virtio-snd message completions) must advertise
// SNDRV_PCM_INFO_BATCH, as Linux sound/virtio/virtio_pcm.c does. Without it
// PipeWire keeps no extra headroom and underruns whenever a completion lands
// late; frame-granular hardware (HDA) must not claim it.
test!(alsa_pcm_hw_params_reports_batch_per_device, {
    let fixture = Fixture::new();
    let m = Memory::new();
    let f = fixture.pcm(false);
    configure(f.as_ref(), &m, 3).unwrap();
    assert_eq!(get32(&m.bytes.lock(), 128 + 520), params::INFO);
    drop(f);
    fixture.backend.batch.store(true, Ordering::Release);
    let f = fixture.pcm(false);
    configure(f.as_ref(), &m, 3).unwrap();
    assert_eq!(
        get32(&m.bytes.lock(), 128 + 520),
        params::INFO | 0x10 | 0x1_0000
    );
});

test!(alsa_pcm_refine_and_linux_errno_precedence, {
    let fixture = Fixture::new();
    let f = fixture.pcm(false);
    let m = Memory::new();
    assert_eq!(ioctl(f.as_ref(), &m, 0, 2, 4, 64), Ok(0));
    assert_eq!(get32(&m.bytes.lock(), 64), 0x20012);
    assert_eq!(run(f.read(0, &mut [0; 4])), Err(FsError::InvalidData));
    // pcm_native: unknown word never accesses the argument; TSTAMP ignores it.
    assert_eq!(ioctl(f.as_ref(), &m, 0xfe, 3, 4096, 0), Ok((-25i64) as u64));
    assert_eq!(ioctl(f.as_ref(), &m, 2, 1, 4, 0), Ok(0));
    assert_eq!(ioctl(f.as_ref(), &m, 0, 2, 4, 0), Err(FsError::BadAddress));
    assert_eq!(
        ioctl(f.as_ref(), &m, 0x12, 0, 0, 0),
        Err(FsError::BadFileState)
    );
    assert_eq!(
        ioctl(f.as_ref(), &m, 0x40, 0, 0, 0),
        Err(FsError::BadFileState)
    );
    assert_eq!(
        ioctl(f.as_ref(), &m, 0x21, 2, 8, 0),
        Err(FsError::BadFileState)
    );
    assert_eq!(
        f.poll_readiness() & (POLL_OUT | POLL_ERR),
        POLL_OUT | POLL_ERR
    );
    m.put(128, &any_params(3));
    assert_eq!(ioctl(f.as_ref(), &m, 0x10, 3, 608, 128), Ok(0));
    assert_eq!(get32(&m.bytes.lock(), 128 + 36), 1 << 2);
    assert_eq!(get32(&m.bytes.lock(), 128 + 260 + 3 * 12), 48000);
    let mut impossible = any_params(3);
    put32(&mut impossible, 36, 1 << 10);
    m.put(128, &impossible);
    assert_eq!(
        ioctl(f.as_ref(), &m, 0x10, 3, 608, 128),
        Err(FsError::InvalidData)
    );
    configure(f.as_ref(), &m, 3).unwrap();
    // SW_PARAMS.boundary is output, not an input requirement.
    let mut sw = [0; 136];
    put32(&mut sw, 4, 1);
    put64(&mut sw, 16, 64);
    put64(&mut sw, 32, 256);
    put64(&mut sw, 40, 256);
    m.put(1024, &sw);
    assert_eq!(ioctl(f.as_ref(), &m, 0x13, 3, 136, 1024), Ok(0));
    assert!(m.word(1024 + 64) > 256);
    assert_eq!(ioctl(f.as_ref(), &m, 0x61, 0, 0, 0), Ok((-114i64) as u64));
    assert_eq!(
        ioctl(f.as_ref(), &m, 0x45, 1, 4, 0),
        Err(FsError::BadFileState)
    );
});

test!(alsa_pcm_rw_backpressure_xrun_and_recovery, {
    let fixture = Fixture::new();
    let f = fixture.pcm(false);
    let m = Memory::new();
    configure(f.as_ref(), &m, 3).unwrap();
    m.put(4096, &[0x33; 1024]);
    let mut transfer = [0; 24];
    put64(&mut transfer, 8, 4096);
    put64(&mut transfer, 16, 256);
    m.put(2048, &transfer);
    assert_eq!(ioctl(f.as_ref(), &m, 0x50, 1, 24, 2048), Ok(0));
    assert_eq!(m.word(2048), 256);
    assert_eq!(fixture.backend.written.load(Ordering::Acquire), 1024);
    assert_eq!(f.poll_readiness() & POLL_OUT, 0);
    assert_eq!(
        ioctl(f.as_ref(), &m, 0x50, 1, 24, 2048),
        Err(FsError::WouldBlock)
    );
    fixture.backend.position[0].store(64, Ordering::Release);
    assert_ne!(f.poll_readiness() & POLL_OUT, 0);
    fixture.backend.position[0].store(257, Ordering::Release);
    assert_ne!(f.poll_readiness() & POLL_ERR, 0);
    assert_eq!(
        ioctl(f.as_ref(), &m, 0x21, 2, 8, 64),
        Err(FsError::StreamXrun)
    );
    assert_eq!(ioctl(f.as_ref(), &m, 0x40, 0, 0, 0), Ok(0));
    assert_eq!(f.poll_readiness() & POLL_ERR, 0);
});

// `snd_card_disconnect`: whoever waits for a card that is removed is told, and
// its open files only fail from then on.
test!(alsa_removed_card_ends_its_files, {
    const XFER: u8 = 0x50;
    const DRAIN: u8 = 0x44;
    let gone = POLL_ERR | POLL_NVAL;
    let none = FsError::NoDevice;
    // One program waits for room, another for the end of what it plays.
    for (nr, dir, size, told) in [(XFER, 1, 24, FsError::BadFileState), (DRAIN, 0, 0, none)] {
        let fixture = Fixture::new();
        let other = Fixture::new();
        let m = Memory::new();
        let (f, capture) = (fixture.pcm(false), fixture.pcm(true));
        let linked = other.pcm(false);
        let control = fixture.control();
        for f in [&f, &capture, &linked] {
            configure(f.as_ref(), &m, 3).unwrap();
        }
        m.files.lock().push(linked.clone());
        // Not descriptor 0, which would be a null argument.
        m.files.lock().push(linked.clone());
        assert_eq!(ioctl(capture.as_ref(), &m, 0x60, 1, 4, 1), Ok(0));
        m.put(64, &1u32.to_ne_bytes());
        ctl(control.as_ref(), &m, 0x16, 4, 64).unwrap();
        assert_eq!(control.poll_readiness(), 0);
        let mut transfer = [0; 24];
        put64(&mut transfer, 8, 4096);
        put64(&mut transfer, 16, 256);
        m.put(2048, &transfer);
        assert_eq!(ioctl(f.as_ref(), &m, XFER, 1, 24, 2048), Ok(0));
        assert_eq!(state(f.as_ref(), &m), 3);
        assert_eq!(f.poll_readiness(), 0);
        m.put(2048, &transfer);
        m.blocking.store(true, Ordering::Release);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        let mut waits = f.ioctl_user(command(b'A', nr, dir, size), 2048, &m);
        assert!(waits.as_mut().poll(&mut cx).is_pending());

        crate::unregister_hardware_card(fixture.card);
        assert_eq!(f.poll_readiness(), gone);
        assert_eq!(capture.poll_readiness(), gone);
        assert_eq!(control.poll_readiness(), gone);
        let until = narf_time::Deadline::after_ms(2);
        while !until.expired() {
            core::hint::spin_loop();
        }
        assert_eq!(
            waits.as_mut().poll(&mut cx),
            core::task::Poll::Ready(Err(told))
        );
        drop(waits);
        m.blocking.store(false, Ordering::Release);
        assert_eq!(run(f.write(0, &[0; 4])), Err(none));
        assert_eq!(run(capture.read(0, &mut [0; 4])), Err(none));
        for nr in [0x40, 0x42, 0x43, 0x44, 0x61] {
            assert_eq!(ioctl(f.as_ref(), &m, nr, 0, 0, 0), Err(none));
        }
        assert_eq!(f.mmap_backing(0, 4096).unwrap_err(), none);
        assert_eq!(run(control.read(0, &mut [0; 72])), Err(none));
        assert_eq!(ctl(control.as_ref(), &m, 0x16, 4, 64), Err(none));
        // The other card's stream has lost the one that it was linked to, as
        // if that had been closed.
        linked.poll_readiness();
        assert_eq!(state(linked.as_ref(), &m), 1);
        assert_eq!(ioctl(linked.as_ref(), &m, 0x40, 0, 0, 0), Ok(0));
        // The hardware is let go of with the last file.
        let claimed = || fixture.backend.claimed[0].load(Ordering::Acquire);
        assert!(claimed());
        drop(f);
        assert!(!claimed());
    }
});

// `snd_pcm_release`: the device is free when close(2) returns, whoever may
// still look at the stream.
test!(alsa_close_frees_the_device_at_once, {
    let fixture = Fixture::new();
    let m = Memory::new();
    for playing in [false, true] {
        let f = fixture.pcm(false);
        let pump = crate::devfs_bridge::pcm_from_file(f.as_ref()).unwrap();
        if playing {
            configure(f.as_ref(), &m, 0).unwrap();
            let mut sync = [0; 136];
            put32(&mut sync, 0, 4);
            put64(&mut sync, 72, 256);
            m.put(1024, &sync);
            ioctl(f.as_ref(), &m, 0x23, 3, 136, 1024).unwrap();
            ioctl(f.as_ref(), &m, 0x42, 0, 0, 0).unwrap();
        }
        drop(f);
        let again = fixture.pcm(false);
        // The old stream does nothing to the new one.
        pump.refresh();
        assert!(fixture.backend.claimed[0].load(Ordering::Acquire));
        drop(again);
        assert!(!fixture.backend.claimed[0].load(Ordering::Acquire));
    }
});

test!(alsa_pcm_mmap_commit_and_backing_lifetime, {
    let fixture = Fixture::new();
    let f = fixture.pcm(false);
    let m = Memory::new();
    configure(f.as_ref(), &m, 0).unwrap();
    assert!(f.validate_mmap(0, 8192, 3, 1).is_err());
    assert!(f.validate_mmap(0, 4096, 3, 2).is_err());
    let data = f.mmap_backing(0, 4096).unwrap();
    // SYNC_APPLPTR requires the ioctl commit path, including on x86.
    assert_eq!(
        f.mmap_backing(0x81000000, 4096).unwrap_err(),
        FsError::NoDeviceAddress
    );
    m.put(64, &0x20010u32.to_ne_bytes());
    ioctl(f.as_ref(), &m, 4, 1, 4, 64).unwrap();
    let status = f.mmap_backing(0x80000000, 4096);
    if cfg!(target_arch = "aarch64") {
        assert_eq!(status.as_ref().unwrap_err(), &FsError::NoDeviceAddress);
    }
    // SAFETY: these are freshly retained device-owned pages, accessible via
    // the physical direct map; atomic words match the mmap protocol offsets.
    unsafe {
        let ptr = narf_memory::PhysAddr::new(data.frames[0]).kernel_mut_ptr::<u8>();
        core::ptr::write_bytes(ptr, 0x44, 1024);
    }
    let mut sync = [0; 136];
    put32(&mut sync, 0, 4);
    put64(&mut sync, 72, 256);
    m.put(1024, &sync);
    ioctl(f.as_ref(), &m, 0x23, 3, 136, 1024).unwrap();
    ioctl(f.as_ref(), &m, 0x42, 0, 0, 0).unwrap();
    f.poll_readiness();
    assert_eq!(fixture.backend.written.load(Ordering::Acquire), 1024);
    fixture.backend.position[0].store(128, Ordering::Release);
    f.poll_readiness();
    // SAFETY: retained status page, aligned atomic hardware pointer word.
    if let Ok(status) = &status {
        // SAFETY: retained status page, aligned atomic hardware pointer word.
        let hw = unsafe {
            (&*narf_memory::PhysAddr::new(status.frames[0] + 8).kernel_ptr::<AtomicU64>())
                .load(Ordering::Acquire)
        };
        assert_eq!(hw, 128);
    }
    ioctl(f.as_ref(), &m, 0x43, 0, 0, 0).unwrap();
    assert_eq!(
        ioctl(f.as_ref(), &m, 0x12, 0, 0, 0),
        Err(FsError::BadFileState)
    );
    drop(data);
    ioctl(f.as_ref(), &m, 0x12, 0, 0, 0).unwrap();
    drop(f);
    if let Ok(status) = status {
        assert!(status.lifetime.is_some());
    }
});

test!(
    alsa_large_transfers_null_silence_and_zero_size_precedence,
    {
        let fixture = Fixture::new();
        let f = fixture.pcm(false);
        let m = Memory::new();
        configure(f.as_ref(), &m, 3).unwrap();
        let mut transfer = [0; 24];
        // A request larger than the staging limit copies only what fits. Null
        // playback data has Linux's explicit silence meaning, not EFAULT.
        put64(&mut transfer, 16, 100_000);
        m.put(2048, &transfer);
        assert_eq!(ioctl(f.as_ref(), &m, 0x50, 1, 24, 2048), Ok(0));
        assert_eq!(m.word(2048), 256);
        fixture.backend.position[0].store(257, Ordering::Release);
        f.poll_readiness();
        put64(&mut transfer, 16, 0);
        m.put(2048, &transfer);
        assert_eq!(ioctl(f.as_ref(), &m, 0x50, 1, 24, 2048), Ok(0));
        assert_eq!(m.word(2048), 0);
        m.put(64, &1u64.to_ne_bytes());
        assert_eq!(
            ioctl(f.as_ref(), &m, 0x46, 1, 8, 64),
            Err(FsError::StreamXrun)
        );
        assert_eq!(m.word(64) as i64, -32);
        m.put(64, &0u64.to_ne_bytes());
        assert_eq!(ioctl(f.as_ref(), &m, 0x46, 1, 8, 64), Ok(0));
    }
);

test!(
    alsa_capture_rejects_pointer_commit_beyond_available_frames,
    {
        let fixture = Fixture::new();
        let f = fixture.pcm(true);
        let m = Memory::new();
        configure(f.as_ref(), &m, 0).unwrap();
        ioctl(f.as_ref(), &m, 0x42, 0, 0, 0).unwrap();
        fixture.backend.position[1].store(64, Ordering::Release);
        let mut sync = [0; 136];
        put32(&mut sync, 0, 4);
        put64(&mut sync, 72, 65);
        m.put(1024, &sync);
        assert_eq!(
            ioctl(f.as_ref(), &m, 0x23, 3, 136, 1024),
            Err(FsError::InvalidData)
        );
        put64(&mut sync, 72, 64);
        m.put(1024, &sync);
        assert_eq!(ioctl(f.as_ref(), &m, 0x23, 3, 136, 1024), Ok(0));
        assert_eq!(m.word(1024 + 72), 64);
        assert_eq!(f.poll_readiness() & POLL_ERR, 0);
    }
);

test!(alsa_capture_sync_ptr_and_planar_transfer, {
    let fixture = Fixture::new();
    let f = fixture.pcm(true);
    let m = Memory::new();
    configure(f.as_ref(), &m, 4).unwrap();
    assert_eq!(run(f.write(0, &[0; 4])), Err(FsError::InvalidData));
    let mut x = [0; 24];
    put64(&mut x, 8, 4096);
    put64(&mut x, 16, 16);
    m.put(2048, &x);
    m.put(4096, &8192u64.to_ne_bytes());
    m.put(4104, &12288u64.to_ne_bytes());
    assert_eq!(
        ioctl(f.as_ref(), &m, 0x53, 2, 24, 2048),
        Err(FsError::WouldBlock)
    );
    fixture.backend.position[1].store(64, Ordering::Release);
    assert_ne!(f.poll_readiness() & POLL_IN, 0);
    assert_eq!(ioctl(f.as_ref(), &m, 0x53, 2, 24, 2048), Ok(0));
    assert_eq!(m.word(2048), 16);
    assert_eq!(&m.bytes.lock()[8192..8224], &[0x5a; 32]);
    assert_eq!(&m.bytes.lock()[12288..12320], &[0x5a; 32]);
    let mut sync = [0; 136];
    put32(&mut sync, 0, 7);
    m.put(1024, &sync);
    assert_eq!(ioctl(f.as_ref(), &m, 0x23, 3, 136, 1024), Ok(0));
    assert_eq!(m.word(1024 + 72), 16);
    assert_eq!(m.word(1024 + 16), 64);
});

test!(alsa_mixer_nested_pointers_events_and_locks, {
    let fixture = Fixture::new();
    let first = fixture.control();
    let second = fixture.control();
    let m = Memory::new();
    let ctl = |f: &dyn FileOps, nr, dir, size, arg| {
        run(f.ioctl_user(command(b'U', nr, dir, size), arg, &m))
    };
    let mut list = [0; 80];
    put32(&mut list, 4, 1);
    put64(&mut list, 16, 4096);
    m.put(128, &list);
    assert_eq!(ctl(first.as_ref(), 0x10, 3, 80, 128), Ok(0));
    assert_eq!(get32(&m.bytes.lock(), 128 + 12), 1);
    assert_eq!(get32(&m.bytes.lock(), 4096), 1);
    assert_eq!(run(first.write(0, b"0 50\n")), Err(FsError::InvalidData));
    put64(&mut list, 16, u64::MAX);
    m.put(128, &list);
    assert_eq!(
        ctl(first.as_ref(), 0x10, 3, 80, 128),
        Err(FsError::BadAddress)
    );
    let mut id = [0; 64];
    put32(&mut id, 0, 1);
    m.put(128, &id);
    assert_eq!(
        ctl(first.as_ref(), 0x15, 1, 64, 128),
        Err(FsError::InvalidData)
    );
    assert_eq!(ctl(first.as_ref(), 0x14, 1, 64, 128), Ok(0));
    assert_eq!(ctl(second.as_ref(), 0x14, 1, 64, 128), Err(FsError::Busy));
    assert_eq!(
        ctl(second.as_ref(), 0x15, 1, 64, 128),
        Err(FsError::OperationNotPermitted)
    );
    m.put(64, &1u32.to_ne_bytes());
    ctl(second.as_ref(), 0x16, 3, 4, 64).unwrap();
    let mut value = alloc::vec![0;1224];
    put32(&mut value, 0, 1);
    put64(&mut value, 72, 35);
    put64(&mut value, 80, 35);
    m.put(128, &value);
    assert_eq!(ctl(first.as_ref(), 0x13, 3, 1224, 128), Ok(0));
    assert_ne!(second.poll_readiness() & POLL_IN, 0);
    let mut event = [0; 72];
    assert_eq!(run(second.read(0, &mut event)), Ok(72));
    assert_eq!(get32(&event, 4), 1);
    assert_eq!(get32(&event, 8), 1);
    assert_eq!(second.poll_readiness() & POLL_IN, 0);
    let mut tlv = [0; 8];
    put32(&mut tlv, 0, 1);
    put32(&mut tlv, 4, 8);
    m.put(128, &tlv);
    assert_eq!(
        ctl(first.as_ref(), 0x1a, 3, 8, 128),
        Err(FsError::NoDeviceAddress)
    );
    assert_eq!(ctl(first.as_ref(), 0xd0, 3, 4, 0), Ok((-92i64) as u64));
});

fn state(f: &dyn FileOps, m: &Memory) -> u32 {
    ioctl(f, m, 0x20, 2, 152, 2048).unwrap();
    get32(&m.bytes.lock(), 2048)
}
fn policy(f: &dyn FileOps, m: &Memory, start: u64, stop: u64, threshold: u64, silence: u64) {
    let mut b = alloc::vec![0;136];
    put64(&mut b, 16, 1);
    put64(&mut b, 32, start);
    put64(&mut b, 40, stop);
    put64(&mut b, 48, threshold);
    put64(&mut b, 56, silence);
    m.put(1024, &b);
    ioctl(f, m, 0x13, 3, 136, 1024).unwrap();
}
fn ctl(f: &dyn FileOps, m: &Memory, nr: u8, size: u32, at: u64) -> Result<u64, FsError> {
    run(f.ioctl_user(
        command(
            b'U',
            nr,
            if matches!(nr, 0x14 | 0x15) { 1 } else { 3 },
            size,
        ),
        at,
        m,
    ))
}
fn user_info(name: &str, kind: u32, count: u32, elements: u32) -> Vec<u8> {
    let mut b = alloc::vec![0;272];
    put32(&mut b, 4, 2);
    string(&mut b, 16, 44, name);
    put32(&mut b, 64, kind);
    put32(&mut b, 68, 3 | 32);
    put32(&mut b, 72, count);
    put32(&mut b, 76, elements);
    put64(&mut b, 88, 100);
    b
}
test!(alsa_linked_pause_resume_and_suspend, {
    let fixture = Fixture::new();
    let m = Memory::new();
    let p = fixture.pcm(false);
    let c = fixture.pcm(true);
    m.files.lock().extend([p.clone(), c.clone()]);
    configure(p.as_ref(), &m, 3).unwrap();
    configure(c.as_ref(), &m, 3).unwrap();
    policy(p.as_ref(), &m, 1024, 256, 0, 0);
    assert_eq!(
        ioctl(p.as_ref(), &m, 0x60, 1, 4, 99),
        Err(FsError::BadFileState)
    );
    assert_eq!(
        ioctl(p.as_ref(), &m, 0x60, 1, 4, 0),
        Err(FsError::InvalidData)
    );
    assert_eq!(ioctl(p.as_ref(), &m, 0x60, 1, 4, 1), Ok(0));
    assert_eq!(ioctl(p.as_ref(), &m, 0x60, 1, 4, 1), Ok((-114i64) as u64));
    run(p.write(0, &[7; 256])).unwrap();
    ioctl(p.as_ref(), &m, 0x42, 0, 0, 0).unwrap();
    assert_eq!(state(c.as_ref(), &m), 3);
    ioctl(c.as_ref(), &m, 0x45, 1, 4, 1).unwrap();
    assert_eq!(state(p.as_ref(), &m), 6);
    assert_eq!(state(c.as_ref(), &m), 6);
    assert!(fixture.backend.paused[0].load(Ordering::Acquire));
    assert!(fixture.backend.paused[1].load(Ordering::Acquire));
    run(p.write(0, &[9; 64])).unwrap();
    ioctl(p.as_ref(), &m, 0x45, 1, 4, 0).unwrap();
    assert_eq!(state(c.as_ref(), &m), 3);
    run(Box::pin(crate::suspend_hardware_card(fixture.card))).unwrap();
    assert_eq!(state(p.as_ref(), &m), 7);
    assert_ne!(p.poll_readiness() & POLL_ERR, 0);
    assert_eq!(run(p.write(0, &[0; 4])), Err(FsError::StreamSuspended));
    assert_eq!(
        ioctl(p.as_ref(), &m, 0x22, 0, 0, 0),
        Err(FsError::StreamSuspended)
    );
    ioctl(c.as_ref(), &m, 0x47, 0, 0, 0).unwrap();
    assert_eq!(state(p.as_ref(), &m), 3);
    ioctl(c.as_ref(), &m, 0x43, 0, 0, 0).unwrap();
    assert_eq!(state(p.as_ref(), &m), 1);
    ioctl(p.as_ref(), &m, 0x61, 0, 0, 0).unwrap();
    assert_eq!(ioctl(c.as_ref(), &m, 0x61, 0, 0, 0), Ok((-114i64) as u64));
});
test!(alsa_group_autostart_failure_and_close, {
    let a = Fixture::new();
    let b = Fixture::new();
    let m = Memory::new();
    let p = a.pcm(false);
    let c = b.pcm(true);
    configure(p.as_ref(), &m, 3).unwrap();
    configure(c.as_ref(), &m, 3).unwrap();
    m.files.lock().push(c.clone());
    ioctl(p.as_ref(), &m, 0x60, 1, 4, 0).unwrap();
    b.backend.fail_start.store(true, Ordering::Release);
    // pcm_lib.c returns copied bytes even when the automatic group start fails.
    assert_eq!(run(p.write(0, &[0; 128])), Ok(128));
    assert_eq!(run(p.write(0, &[0; 4])), Err(FsError::StreamXrun));
    assert_eq!(state(p.as_ref(), &m), 4);
    assert_eq!(state(c.as_ref(), &m), 4);
    ioctl(p.as_ref(), &m, 0x40, 0, 0, 0).unwrap();
    let mut xfer = [0; 24];
    put64(&mut xfer, 16, 32);
    m.put(4096, &xfer);
    assert_eq!(ioctl(p.as_ref(), &m, 0x50, 1, 24, 4096), Ok(0));
    assert_eq!(m.word(4096), 32);
    assert_eq!(state(c.as_ref(), &m), 4);
    b.backend.fail_start.store(false, Ordering::Release);
    ioctl(p.as_ref(), &m, 0x40, 0, 0, 0).unwrap();
    run(p.write(0, &[0; 128])).unwrap();
    assert_eq!(state(c.as_ref(), &m), 3);
    m.files.lock().clear();
    // An in-flight group operation owns a runtime Arc, not the file. Closing
    // the file must still stop its peers while that runtime remains retained.
    let retained = crate::devfs_bridge::pcm_from_file(c.as_ref()).unwrap();
    drop(c);
    assert_eq!(state(p.as_ref(), &m), 1);
    drop(retained);
});
test!(alsa_silence_and_boundary_playback, {
    let fixture = Fixture::new();
    let m = Memory::new();
    let p = fixture.pcm(false);
    configure(p.as_ref(), &m, 0).unwrap();
    policy(p.as_ref(), &m, 1024, 256, 128, 64);
    // PREPARED silence occupies real backend slots, but is not application data.
    ioctl(p.as_ref(), &m, 0x20, 2, 152, 2048).unwrap();
    assert!(fixture.backend.written.load(Ordering::Acquire) >= 256);
    let backing = p.mmap_backing(0, 4096).unwrap();
    let address = narf_memory::PhysAddr::new(backing.frames[0]).kernel_mut_ptr::<u8>();
    // SAFETY: retained owned PCM mapping; the first 64 frames fit this page.
    unsafe {
        core::ptr::write_bytes(address, 0x6d, 256);
    }
    let mut sync = alloc::vec![0;136];
    put32(&mut sync, 0, 4);
    put64(&mut sync, 72, 64);
    m.put(3000, &sync);
    ioctl(p.as_ref(), &m, 0x23, 3, 136, 3000).unwrap();
    assert!(fixture.backend.samples.lock()[..256]
        .iter()
        .all(|b| *b == 0x6d));
    ioctl(p.as_ref(), &m, 0x42, 0, 0, 0).unwrap();
    fixture.backend.position[0].store(65, Ordering::Release);
    assert_eq!(state(p.as_ref(), &m), 4); // silence never masks normal XRUN policy
    ioctl(p.as_ref(), &m, 0x40, 0, 0, 0).unwrap();
    policy(p.as_ref(), &m, 1024, u64::MAX, 0, 0);
    let boundary = m.word(1088);
    policy(p.as_ref(), &m, boundary, boundary, 0, boundary);
    ioctl(p.as_ref(), &m, 0x40, 0, 0, 0).unwrap();
    // PREPARE initializes silence before mmap writers populate their samples.
    // SAFETY: the retained PCM backing still owns this complete sample range.
    unsafe {
        core::ptr::write_bytes(address, 0x3c, 256);
    }
    ioctl(p.as_ref(), &m, 0x42, 0, 0, 0).unwrap(); // empty boundary-mode start is valid
    assert!(fixture.backend.samples.lock()[..256]
        .iter()
        .all(|b| *b == 0x3c));
    fixture.backend.position[0].store(1024, Ordering::Release);
    assert_eq!(state(p.as_ref(), &m), 3);
    assert_eq!(m.word(2048 + 64), 1280); // Linux avail may exceed buffer_size
    assert!(fixture.backend.samples.lock().iter().all(|b| *b == 0));
    ioctl(p.as_ref(), &m, 0x43, 0, 0, 0).unwrap();
});
test!(alsa_user_controls_tlv_events_and_ownership, {
    let fixture = Fixture::new();
    let m = Memory::new();
    let a = fixture.control();
    let b = fixture.control();
    m.put(64, &1u32.to_ne_bytes());
    ctl(b.as_ref(), &m, 0x16, 4, 64).unwrap();
    m.put(128, &user_info("User Volume", 2, 2, 2));
    ctl(a.as_ref(), &m, 0x17, 272, 128).unwrap();
    let mut id = m.bytes.lock()[128..192].to_vec();
    let num = get32(&id, 0);
    m.put(1024, &id);
    ctl(a.as_ref(), &m, 0x11, 272, 1024).unwrap();
    assert_eq!(get32(&m.bytes.lock(), 1024 + 76), 42);
    assert_eq!(get32(&m.bytes.lock(), 1024 + 68) & (512 | 1024), 512 | 1024);
    let mut value = alloc::vec![0;1224];
    value[..64].copy_from_slice(&id);
    put64(&mut value, 72, 21);
    put64(&mut value, 80, 22);
    m.put(2048, &value);
    assert_eq!(
        ctl(b.as_ref(), &m, 0x13, 1224, 2048),
        Err(FsError::OperationNotPermitted)
    );
    ctl(a.as_ref(), &m, 0x13, 1224, 2048).unwrap();
    ctl(b.as_ref(), &m, 0x12, 1224, 2048).unwrap();
    assert_eq!(m.word(2048 + 80), 22);
    let mut tlv = alloc::vec![0;24];
    put32(&mut tlv, 0, num);
    put32(&mut tlv, 4, 16);
    put32(&mut tlv, 8, 1);
    put32(&mut tlv, 12, 8);
    put32(&mut tlv, 16, 100);
    m.put(4096, &tlv);
    assert_eq!(ctl(a.as_ref(), &m, 0x1b, 8, 4096), Ok(1));
    assert_eq!(ctl(a.as_ref(), &m, 0x1b, 8, 4096), Ok(0));
    assert_eq!(
        ctl(b.as_ref(), &m, 0x1b, 8, 4096),
        Err(FsError::OperationNotPermitted)
    );
    m.put(4100, &8u32.to_ne_bytes());
    assert_eq!(ctl(b.as_ref(), &m, 0x1a, 8, 4096), Err(FsError::NoSpace));
    m.put(4100, &16u32.to_ne_bytes());
    ctl(b.as_ref(), &m, 0x1a, 8, 4096).unwrap();
    assert_eq!(get32(&m.bytes.lock(), 4112), 100);
    let mut events = [0; 144];
    assert_eq!(run(b.read(0, &mut events)), Ok(144));
    assert_eq!(get32(&events, 4), 1 | 2 | 4 | 8);
    assert_eq!(get32(&events, 76), 2 | 4 | 8);
    m.put(128, &id);
    assert_eq!(ctl(b.as_ref(), &m, 0x19, 64, 128), Err(FsError::Busy));
    drop(a);
    ctl(b.as_ref(), &m, 0x14, 64, 128).unwrap();
    ctl(b.as_ref(), &m, 0x19, 64, 128).unwrap();
    assert_eq!(ctl(b.as_ref(), &m, 0x11, 272, 128), Err(FsError::NotFound));
    assert_eq!(run(b.read(0, &mut events)), Ok(144));
    assert_eq!(get32(&events, 4), u32::MAX);
    put32(&mut id, 0, num + 1);
    m.put(128, &id);
    assert_eq!(ctl(b.as_ref(), &m, 0x11, 272, 128), Err(FsError::NotFound));
});
test!(alsa_user_enum_replace_and_validation, {
    let fixture = Fixture::new();
    let m = Memory::new();
    let c = fixture.control();
    let mut b = user_info("Input Route", 3, 1, 1);
    put32(&mut b, 80, 2);
    put64(&mut b, 152, 1024);
    put32(&mut b, 160, 8);
    m.put(1024, b"Mic\0Aux\0");
    m.put(128, &b);
    ctl(c.as_ref(), &m, 0x17, 272, 128).unwrap();
    let num = get32(&m.bytes.lock(), 128);
    m.put(128 + 84, &99u32.to_ne_bytes());
    ctl(c.as_ref(), &m, 0x11, 272, 128).unwrap();
    assert_eq!(&m.bytes.lock()[128 + 88..128 + 92], b"Aux\0");
    assert_eq!(m.word(128 + 152), 0);
    let mut v = alloc::vec![0;1224];
    put32(&mut v, 0, num);
    put32(&mut v, 72, 2);
    m.put(2048, &v);
    assert_eq!(
        ctl(c.as_ref(), &m, 0x13, 1224, 2048),
        Err(FsError::InvalidData)
    );
    // REPLACE removes the old group before validating the replacement count.
    put32(&mut b, 72, 0);
    m.put(128, &b);
    assert_eq!(
        ctl(c.as_ref(), &m, 0x18, 272, 128),
        Err(FsError::InvalidData)
    );
    m.put(128, &num.to_ne_bytes());
    assert_eq!(ctl(c.as_ref(), &m, 0x11, 272, 128), Err(FsError::NotFound));
    put32(&mut b, 72, 1);
    put64(&mut b, 152, 0);
    m.put(128, &b);
    assert_eq!(
        ctl(c.as_ref(), &m, 0x17, 272, 128),
        Err(FsError::BadAddress)
    );
});

test!(alsa_user_control_types_and_copy_fault_rollback, {
    let fixture = Fixture::new();
    let m = Memory::new();
    let c = fixture.control();
    // SUBSCRIBE only copies out when querying with a negative argument.
    m.put(64, &1u32.to_ne_bytes());
    m.read_only.store(64, Ordering::Release);
    assert_eq!(ctl(c.as_ref(), &m, 0x16, 4, 64), Ok(0));
    m.put(64, &(-1i32).to_ne_bytes());
    assert_eq!(ctl(c.as_ref(), &m, 0x16, 4, 64), Err(FsError::BadAddress));
    m.read_only.store(0, Ordering::Release);
    for (kind, count, bytes) in [
        (1, 128, 1024),
        (2, 128, 1024),
        (3, 128, 512),
        (4, 512, 512),
        (5, 1, 176),
        (6, 64, 512),
    ] {
        let mut b = user_info("Typed Control", kind, count, 1);
        if kind == 3 {
            put32(&mut b, 80, 2);
            put64(&mut b, 152, 4096);
            put32(&mut b, 160, 4);
            m.put(4096, b"A\0B\0");
        }
        m.put(128, &b);
        ctl(c.as_ref(), &m, 0x17, 272, 128).unwrap();
        let id = m.bytes.lock()[128..192].to_vec();
        let mut v = alloc::vec![0;1224];
        v[..64].copy_from_slice(&id);
        if matches!(kind, 4 | 5) {
            v[72..72 + bytes].fill(0xa5);
        } else if kind == 3 {
            for i in 0..count as usize {
                put32(&mut v, 72 + i * 4, 1);
            }
        } else {
            for i in 0..count as usize {
                put64(&mut v, 72 + i * 8, 1);
            }
        }
        m.put(2048, &v);
        ctl(c.as_ref(), &m, 0x13, 1224, 2048).unwrap();
        m.put(2120, &alloc::vec![0xcc;1152]);
        ctl(c.as_ref(), &m, 0x12, 1224, 2048).unwrap();
        assert_eq!(&m.bytes.lock()[2120..2120 + bytes], &v[72..72 + bytes]);
        assert!(m.bytes.lock()[2120 + bytes..3272].iter().all(|b| *b == 0));
        m.put(128, &id);
        ctl(c.as_ref(), &m, 0x19, 64, 128).unwrap();
    }
    let b = user_info("Copy Fault", 1, 1, 1);
    m.put(128, &b);
    m.read_only.store(128, Ordering::Release);
    assert_eq!(
        ctl(c.as_ref(), &m, 0x17, 272, 128),
        Err(FsError::BadAddress)
    );
    m.read_only.store(0, Ordering::Release);
    assert_eq!(ctl(c.as_ref(), &m, 0x11, 272, 128), Err(FsError::NotFound));
});
test!(alsa_cross_card_suspend_reset_and_xrun_group, {
    let a = Fixture::new();
    let b = Fixture::new();
    let m = Memory::new();
    let p = a.pcm(false);
    let c = b.pcm(true);
    configure(p.as_ref(), &m, 3).unwrap();
    configure(c.as_ref(), &m, 3).unwrap();
    m.files.lock().push(c.clone());
    ioctl(p.as_ref(), &m, 0x60, 1, 4, 0).unwrap();
    run(p.write(0, &[0; 256])).unwrap();
    run(Box::pin(crate::suspend_hardware_card(a.card))).unwrap();
    assert_eq!(state(c.as_ref(), &m), 7);
    ioctl(p.as_ref(), &m, 0x47, 0, 0, 0).unwrap();
    assert_eq!(state(c.as_ref(), &m), 3);
    // A nonzero PAUSE argument is a boolean even above the low 32 bits.
    ioctl(c.as_ref(), &m, 0x45, 1, 4, 1 << 32).unwrap();
    ioctl(p.as_ref(), &m, 0x41, 0, 0, 0).unwrap();
    assert_eq!(state(c.as_ref(), &m), 6);
    run(p.write(0, &[0; 128])).unwrap();
    ioctl(p.as_ref(), &m, 0x45, 1, 4, 0).unwrap();
    a.backend.position[0].store(64, Ordering::Release);
    assert_eq!(state(p.as_ref(), &m), 4);
    assert_ne!(c.poll_readiness() & POLL_ERR, 0);
    assert_eq!(state(c.as_ref(), &m), 4);
    ioctl(p.as_ref(), &m, 0x40, 0, 0, 0).unwrap();
    // No member may start when a peer has freed its hardware parameters.
    ioctl(c.as_ref(), &m, 0x12, 0, 0, 0).unwrap();
    policy(p.as_ref(), &m, 1024, 256, 0, 0);
    run(p.write(0, &[0; 64])).unwrap();
    assert_eq!(
        ioctl(p.as_ref(), &m, 0x42, 0, 0, 0),
        Err(FsError::BadFileState)
    );
    assert_eq!(state(p.as_ref(), &m), 2);
});

/// An HDMI sink's controls the way Linux exposes them: the jack on the CARD
/// interface, the ELD as volatile read-only bytes on the PCM interface.
#[derive(Debug)]
struct HdmiDevice;
impl PcmDevice for HdmiDevice {
    fn open(&self, _: bool, _: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        Err(SoundError::NoSuchDevice)
    }
    fn controls(&self) -> Vec<ControlId> {
        alloc::vec![
            ControlId {
                index: 0,
                kind: ControlKind::HdmiJack,
            },
            ControlId {
                index: 1,
                kind: ControlKind::Eld,
            },
        ]
    }
    fn get_control(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        Ok(match id.kind {
            ControlKind::HdmiJack => ControlValue::boolean(true),
            _ => ControlValue::bytes(&[0x10, 0, 2, 0, 0, 0x10, 0, 1, 9, 7, 7, 0]),
        })
    }
}
test!(alsa_hdmi_jack_and_eld_controls, {
    let card = crate::register_hardware_card(
        crate::CardInfo {
            index: 0,
            driver: "alsa-test",
            id: "HDMI",
            name: "HDMI ABI test",
            playback_count: 1,
            capture_count: 0,
        },
        Arc::new(HdmiDevice),
    );
    let f = crate::devfs_bridge::SoundControlFile::new(card)
        .open_instance_checked(true)
        .unwrap()
        .unwrap();
    let m = Memory::new();
    // Looked up by name and interface, as alsa-lib's hctl does.
    let mut id = [0u8; 64];
    put32(&mut id, 4, 3);
    id[16..19].copy_from_slice(b"ELD");
    let mut info = alloc::vec![0; 272];
    info[..64].copy_from_slice(&id);
    m.put(128, &info);
    ctl(f.as_ref(), &m, 0x11, 272, 128).unwrap();
    let bytes = m.bytes.lock()[128..400].to_vec();
    assert_eq!(get32(&bytes, 0), 2); // numid
    assert_eq!(get32(&bytes, 64), 4); // SNDRV_CTL_ELEM_TYPE_BYTES
    assert_eq!(get32(&bytes, 68) & 7, 1 | 4); // READ | VOLATILE
    assert_eq!(get32(&bytes, 72), 12); // the ELD's length
    let mut value = alloc::vec![0; 1224];
    value[..64].copy_from_slice(&id);
    m.put(2048, &value);
    ctl(f.as_ref(), &m, 0x12, 1224, 2048).unwrap();
    assert_eq!(
        m.bytes.lock()[2048 + 72..2048 + 84],
        [0x10, 0, 2, 0, 0, 0x10, 0, 1, 9, 7, 7, 0]
    );
    assert_eq!(
        ctl(f.as_ref(), &m, 0x13, 1224, 2048),
        Err(FsError::OperationNotPermitted)
    );
    // The jack is a boolean on CARD (SNDRV_CTL_ELEM_IFACE_CARD, 0: Linux
    // jack_detect_kctl); MIXER and HWDEP do not find it.
    let mut id = [0u8; 64];
    put32(&mut id, 4, 2);
    let name = b"HDMI/DP,pcm=0 Jack";
    id[16..16 + name.len()].copy_from_slice(name);
    let mut info = alloc::vec![0; 272];
    info[..64].copy_from_slice(&id);
    m.put(128, &info);
    assert_eq!(ctl(f.as_ref(), &m, 0x11, 272, 128), Err(FsError::NotFound));
    put32(&mut info, 4, 1);
    m.put(128, &info);
    assert_eq!(ctl(f.as_ref(), &m, 0x11, 272, 128), Err(FsError::NotFound));
    put32(&mut info, 4, 0);
    m.put(128, &info);
    ctl(f.as_ref(), &m, 0x11, 272, 128).unwrap();
    assert_eq!(get32(&m.bytes.lock(), 128 + 64), 1);
    drop(f);
    crate::unregister_hardware_card(card);
});

/// HDMI digital-output controls as Linux's HDA HDMI codec exposes them:
/// IEC958 status on MIXER (snd_hda_create_dig_out_ctls) and the channel map
/// on PCM with a TLV callback (snd_hdac_add_chmap_ctls).
#[derive(Debug)]
struct DigitalDevice {
    status: IrqSafeSpinLock<[u8; 24]>,
    map: IrqSafeSpinLock<[i32; 8]>,
}
impl PcmDevice for DigitalDevice {
    fn open(&self, _: bool, _: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        Err(SoundError::NoSuchDevice)
    }
    fn controls(&self) -> Vec<ControlId> {
        alloc::vec![
            ControlId {
                index: 0,
                kind: ControlKind::Iec958Default,
            },
            ControlId {
                index: 1,
                kind: ControlKind::ChannelMap,
            },
            ControlId {
                index: 2,
                kind: ControlKind::Iec958ConMask,
            },
        ]
    }
    fn get_control(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        Ok(match id.kind {
            ControlKind::Iec958Default => ControlValue::Iec958(*self.status.lock()),
            ControlKind::Iec958ConMask => ControlValue::iec958(&[0x0f, 0xff]),
            _ => ControlValue::integers(&*self.map.lock()),
        })
    }
    fn set_control(&self, id: ControlId, value: ControlValue) -> Result<(), SoundError> {
        match (id.kind, value) {
            (ControlKind::Iec958Default, ControlValue::Iec958(status)) => {
                *self.status.lock() = status;
            }
            (ControlKind::ChannelMap, ControlValue::Integers { len: 8, values })
                if values.iter().all(|v| (0..=36).contains(v)) =>
            {
                *self.map.lock() = values;
            }
            _ => return Err(SoundError::OutOfRange),
        }
        Ok(())
    }
    fn control_tlv(&self, _: ControlId) -> Result<Vec<u32>, SoundError> {
        // One freely swappable stereo map.
        Ok(alloc::vec![0, 16, 0x102, 8, 3, 4])
    }
}
test!(alsa_iec958_and_channel_map_controls, {
    let card = crate::register_hardware_card(
        crate::CardInfo {
            index: 0,
            driver: "alsa-test",
            id: "HDMI",
            name: "HDMI digital test",
            playback_count: 1,
            capture_count: 0,
        },
        Arc::new(DigitalDevice {
            status: IrqSafeSpinLock::new([0; 24]),
            map: IrqSafeSpinLock::new([3, 4, 0, 0, 0, 0, 0, 0]),
        }),
    );
    let f = crate::devfs_bridge::SoundControlFile::new(card)
        .open_instance_checked(true)
        .unwrap()
        .unwrap();
    let m = Memory::new();
    let element = |numid: u32| {
        let mut b = alloc::vec![0; 272];
        put32(&mut b, 0, numid);
        b
    };
    // IEC958: SNDRV_CTL_ELEM_TYPE_IEC958, one element, read/write.
    m.put(128, &element(1));
    ctl(f.as_ref(), &m, 0x11, 272, 128).unwrap();
    let element_info = m.bytes.lock()[128..400].to_vec();
    assert_eq!(get32(&element_info, 4), 2); // MIXER
    assert_eq!(&element_info[16..39], b"IEC958 Playback Default");
    assert_eq!(get32(&element_info, 64), 5);
    assert_eq!(get32(&element_info, 68), 3);
    assert_eq!(get32(&element_info, 72), 1);
    // The status bytes lead snd_aes_iec958 in the value union.
    let mut value = alloc::vec![0; 1224];
    put32(&mut value, 0, 1);
    value[72..76].copy_from_slice(&[0x06, 0x82, 0, 0x02]);
    value[96] = 0xee; // subcode: not part of the status
    m.put(2048, &value);
    ctl(f.as_ref(), &m, 0x13, 1224, 2048).unwrap();
    m.put(2048, &element(1));
    ctl(f.as_ref(), &m, 0x12, 1224, 2048).unwrap();
    assert_eq!(
        m.bytes.lock()[2048 + 72..2048 + 97],
        [0x06, 0x82, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    // The consumer mask is read-only.
    m.put(128, &element(3));
    ctl(f.as_ref(), &m, 0x11, 272, 128).unwrap();
    assert_eq!(get32(&m.bytes.lock(), 128 + 68) & 3, 1);
    m.put(2048, &element(3));
    ctl(f.as_ref(), &m, 0x12, 1224, 2048).unwrap();
    assert_eq!(m.bytes.lock()[2048 + 72..2048 + 74], [0x0f, 0xff]);
    assert_eq!(
        ctl(f.as_ref(), &m, 0x13, 1224, 2048),
        Err(FsError::OperationNotPermitted)
    );
    // Channel map: PCM interface, eight integers 0..=SNDRV_CHMAP_LAST,
    // TLV_READ | TLV_CALLBACK.
    m.put(128, &element(2));
    ctl(f.as_ref(), &m, 0x11, 272, 128).unwrap();
    let element_info = m.bytes.lock()[128..400].to_vec();
    assert_eq!(get32(&element_info, 4), 3);
    assert_eq!(&element_info[16..36], b"Playback Channel Map");
    assert_eq!(get32(&element_info, 64), 2);
    assert_eq!(get32(&element_info, 68), 3 | 0x10 | 0x1000_0000);
    assert_eq!(get32(&element_info, 72), 8);
    assert_eq!(get64(&element_info, 88), 36);
    let mut value = alloc::vec![0; 1224];
    put32(&mut value, 0, 2);
    for (i, v) in [4u64, 3, 0, 0, 0, 0, 0, 7].iter().enumerate() {
        put64(&mut value, 72 + 8 * i, *v);
    }
    m.put(2048, &value);
    ctl(f.as_ref(), &m, 0x13, 1224, 2048).unwrap();
    m.put(2048, &element(2));
    ctl(f.as_ref(), &m, 0x12, 1224, 2048).unwrap();
    for (i, v) in [4u64, 3, 0, 0, 0, 0, 0, 7].iter().enumerate() {
        assert_eq!(m.word(2048 + 72 + 8 * i), *v);
    }
    put64(&mut value, 72, 37);
    m.put(2048, &value);
    assert_eq!(
        ctl(f.as_ref(), &m, 0x13, 1224, 2048),
        Err(FsError::InvalidData)
    );
    // TLV read: the container; a short buffer is ENOMEM, as Linux's
    // callback reports it; writes and commands are ENXIO.
    let mut tlv = [0; 8];
    put32(&mut tlv, 0, 2);
    put32(&mut tlv, 4, 16);
    m.put(4096, &tlv);
    assert_eq!(
        ctl(f.as_ref(), &m, 0x1a, 8, 4096),
        Err(FsError::OutOfMemory)
    );
    put32(&mut tlv, 4, 64);
    m.put(4096, &tlv);
    ctl(f.as_ref(), &m, 0x1a, 8, 4096).unwrap();
    let words: Vec<u32> = (0..6)
        .map(|i| get32(&m.bytes.lock(), 4104 + 4 * i))
        .collect();
    assert_eq!(words, [0, 16, 0x102, 8, 3, 4]);
    assert_eq!(
        ctl(f.as_ref(), &m, 0x1b, 8, 4096),
        Err(FsError::NoDeviceAddress)
    );
    put32(&mut tlv, 0, 1);
    m.put(4096, &tlv);
    assert_eq!(
        ctl(f.as_ref(), &m, 0x1a, 8, 4096),
        Err(FsError::NoDeviceAddress)
    );
    drop(f);
    crate::unregister_hardware_card(card);
});

/// Two HDMI PCMs the way Linux HDA numbers and names them: devices 3 and 7
/// (`get_empty_pcm_device`), one jack per PCM named after its device, the
/// ELD on the PCM interface at that device, the IEC958 set at the PCM's
/// index.
#[derive(Debug)]
struct PerPcmHdmi;
impl PcmDevice for PerPcmHdmi {
    fn open(&self, _: bool, _: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        Err(SoundError::NoSuchDevice)
    }
    fn pcm_devices(&self, capture: bool) -> Option<Vec<u32>> {
        (!capture).then(|| alloc::vec![3, 7])
    }
    fn controls(&self) -> Vec<ControlId> {
        [
            ControlKind::HdmiJack,
            ControlKind::HdmiJack,
            ControlKind::Eld,
            ControlKind::Eld,
            ControlKind::Iec958Default,
            ControlKind::Iec958Default,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, kind)| ControlId {
            index: index as u32,
            kind,
        })
        .collect()
    }
    fn control_wire(&self, id: ControlId) -> Option<ControlWire> {
        let pcm = id.index % 2;
        let device = [3, 7][pcm as usize];
        Some(match id.kind {
            ControlKind::HdmiJack => ControlWire {
                device: 0,
                index: 0,
                name: Some(alloc::format!("HDMI/DP,pcm={} Jack", device)),
                iface: None,
            },
            ControlKind::Eld => ControlWire {
                device,
                index: 0,
                name: None,
                iface: None,
            },
            _ => ControlWire {
                device: 0,
                index: pcm,
                name: None,
                iface: None,
            },
        })
    }
    fn get_control(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        Ok(match id.kind {
            ControlKind::Eld => ControlValue::bytes(&[]),
            _ => ControlValue::boolean(false),
        })
    }
}
// alsa-lib's cards/HDA-Intel.conf opens `hdmi:CARD,M` as hw device 3, 7,
// ... and writes "IEC958 Playback Default" at index M; ACP finds the jack
// and the ELD by the device it opened. The sound core numbered every card's
// PCMs 0..count and put every control at device 0, index 0, under its
// kind's name, so none of these lookups could succeed.
test!(alsa_hdmi_pcms_at_linux_device_numbers, {
    use narf_filesystem::DirOps as _;
    let card = crate::register_hardware_card(
        crate::CardInfo {
            index: 0,
            driver: "alsa-test",
            id: "HDMI",
            name: "HDMI PCM layout test",
            playback_count: 2,
            capture_count: 0,
        },
        Arc::new(PerPcmHdmi),
    );
    let dir = crate::devfs_bridge::DevSndDir;
    let node = |device: u32| {
        let name = alloc::format!("pcmC{}D{}p", card, device);
        dir.lookup(&name).is_some()
    };
    assert_eq!(
        [node(3), node(7), node(0), node(1)],
        [true, true, false, false]
    );
    let f = crate::devfs_bridge::SoundControlFile::new(card)
        .open_instance_checked(true)
        .unwrap()
        .unwrap();
    let m = Memory::new();
    // SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE walks 3, 7, then -1.
    let next = |previous: i32| {
        m.put(64, &previous.to_ne_bytes());
        run(f.ioctl_user(command(b'U', 0x30, 2, 4), 64, &m)).unwrap();
        get32(&m.bytes.lock(), 64) as i32
    };
    assert_eq!([next(-1), next(3), next(7)], [3, 7, -1]);
    // SNDRV_CTL_IOCTL_PCM_INFO answers for device 7, not for device 0.
    let mut info = alloc::vec![0; 288];
    put32(&mut info, 0, 7);
    m.put(512, &info);
    assert!(ctl(f.as_ref(), &m, 0x31, 288, 512).is_ok());
    put32(&mut info, 0, 0);
    m.put(512, &info);
    assert!(ctl(f.as_ref(), &m, 0x31, 288, 512).is_err());
    // Controls looked up by Linux's ids.
    let numid = |iface: u32, device: u32, index: u32, name: &str| {
        let mut id = alloc::vec![0; 272];
        put32(&mut id, 4, iface);
        put32(&mut id, 8, device);
        put32(&mut id, 60, index);
        id[16..16 + name.len()].copy_from_slice(name.as_bytes());
        m.put(1024, &id);
        ctl(f.as_ref(), &m, 0x11, 272, 1024)
            .ok()
            .map(|_| get32(&m.bytes.lock(), 1024))
    };
    // The jack on CARD (0), not HWDEP (1).
    assert_eq!(numid(0, 0, 0, "HDMI/DP,pcm=7 Jack"), Some(2));
    assert_eq!(numid(1, 0, 0, "HDMI/DP,pcm=7 Jack"), None);
    assert_eq!(numid(3, 7, 0, "ELD"), Some(4));
    assert_eq!(numid(2, 0, 1, "IEC958 Playback Default"), Some(6));
    assert_eq!(numid(0, 0, 0, "HDMI/DP,pcm=0 Jack"), None);
    assert_eq!(numid(3, 0, 0, "ELD"), None);
    drop(f);
    crate::unregister_hardware_card(card);
});

/// Linux card->components and per-PCM names: snd_hda_codec_configure adds
/// "HDA:vendor,subsystem,revision" per codec to the card's components, and
/// patch_hdmi names its PCMs "HDMI 0", "HDMI 1", ... (the snd_pcm id and
/// name). NARF reported no components and gave every PCM the card's id and
/// name.
#[derive(Debug)]
struct NamedPcms;
impl PcmDevice for NamedPcms {
    fn open(&self, _: bool, _: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        Err(SoundError::NoSuchDevice)
    }
    fn pcm_devices(&self, capture: bool) -> Option<Vec<u32>> {
        (!capture).then(|| alloc::vec![3, 7])
    }
    fn components(&self) -> Option<alloc::string::String> {
        Some("HDA:1002aa01,00aa0100,00100800".into())
    }
    fn pcm_name(&self, capture: bool, device: u32) -> Option<alloc::string::String> {
        let pcm = [3, 7].iter().position(|d| *d == device)?;
        (!capture).then(|| alloc::format!("HDMI {}", pcm))
    }
}
// Fails by TestResult, not by panic, so a regression cannot end the boot for
// every test after it.
fn alsa_card_components_and_pcm_names() -> TestResult {
    let card = crate::register_hardware_card(
        crate::CardInfo {
            index: 0,
            driver: "alsa-test",
            id: "HDMI",
            name: "HDA ATI HDMI",
            playback_count: 2,
            capture_count: 0,
        },
        Arc::new(NamedPcms),
    );
    let result = card_components_and_pcm_names(card);
    crate::unregister_hardware_card(card);
    result
}
fn card_components_and_pcm_names(card: u32) -> TestResult {
    let Some(f) = crate::devfs_bridge::SoundControlFile::new(card)
        .open_instance_checked(true)
        .ok()
        .flatten()
    else {
        return TestResult::Fail("open the control device");
    };
    let m = Memory::new();
    // SNDRV_CTL_IOCTL_CARD_INFO into user memory at 1024 (0 is the null
    // pointer the test memory refuses): components[128] at 248.
    if run(f.ioctl_user(command(b'U', 1, 2, 376), 1024, &m)).is_err() {
        return TestResult::Fail("SNDRV_CTL_IOCTL_CARD_INFO");
    }
    let components = b"HDA:1002aa01,00aa0100,00100800\0";
    if m.bytes.lock()[1024 + 248..1024 + 248 + components.len()] != *components {
        return TestResult::Fail("CARD_INFO components are the backend's");
    }
    // SNDRV_CTL_IOCTL_PCM_INFO for device 7: id[64] at 16, name[80] at 80.
    let mut info = alloc::vec![0; 288];
    put32(&mut info, 0, 7);
    m.put(2048, &info);
    if ctl(f.as_ref(), &m, 0x31, 288, 2048).is_err() {
        return TestResult::Fail("SNDRV_CTL_IOCTL_PCM_INFO for device 7");
    }
    let bytes = m.bytes.lock()[2048..2048 + 288].to_vec();
    if bytes[16..23] != *b"HDMI 1\0" || bytes[80..87] != *b"HDMI 1\0" {
        return TestResult::Fail("PCM_INFO id and name are the PCM's own");
    }
    // /proc/asound/cardN/pcm7p/info.
    let text = crate::procfs_bridge::render_pcm_info(card, 7, false);
    if !text.contains("id: HDMI 1\nname: HDMI 1\n") {
        return TestResult::Fail("pcm7p/info carries the PCM's id and name");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/sound/alsa", alsa_card_components_and_pcm_names);

/// Linux HDA advertises interleaved access only (`azx_pcm_hw`: MMAP,
/// MMAP_VALID, INTERLEAVED, ...; no SNDRV_PCM_INFO_NONINTERLEAVED), so
/// HW_REFINE leaves MMAP_INTERLEAVED and RW_INTERLEAVED and PipeWire maps
/// the buffer. NARF offered RW_NONINTERLEAVED on every device, and PipeWire
/// drove the RX 6750 XT's HDMI PCM as planar RW (hw_params "access:
/// RW_NONINTERLEAVED", S32P in pw-top).
fn alsa_interleaved_only_device_offers_no_planar_access() -> TestResult {
    let fixture = Fixture::new();
    fixture
        .backend
        .interleaved_only
        .store(true, Ordering::Release);
    let f = fixture.pcm(false);
    let m = Memory::new();
    // MMAP_INTERLEAVED (0), RW_INTERLEAVED (3) and RW_NONINTERLEAVED (4).
    let mut b = any_params(0);
    put32(&mut b, 4, 1 | (1 << 3) | (1 << 4));
    m.put(128, &b);
    if ioctl(f.as_ref(), &m, 0x10, 3, 608, 128) != Ok(0) {
        return TestResult::Fail("HW_REFINE");
    }
    let (access, info_bits) = {
        let bytes = m.bytes.lock();
        (get32(&bytes, 128 + 4), get32(&bytes, 128 + 520))
    };
    if access != (1 | (1 << 3)) || info_bits & 0x200 != 0 || info_bits & 0x101 != 0x101 {
        return TestResult::Fail("interleaved-only: MMAP and RW interleaved access only");
    }
    m.put(128, &any_params(4));
    if ioctl(f.as_ref(), &m, 0x11, 3, 608, 128).is_ok() {
        return TestResult::Fail("HW_PARAMS refuses RW_NONINTERLEAVED");
    }
    m.put(128, &any_params(3));
    if ioctl(f.as_ref(), &m, 0x11, 3, 608, 128).is_err() {
        return TestResult::Fail("HW_PARAMS takes RW_INTERLEAVED");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/sound/alsa",
    alsa_interleaved_only_device_offers_no_planar_access
);

// Silence in unsigned samples is the middle of the range, not zero: a zero
// fill would pop at full negative swing.
test!(alsa_unsigned_silence_is_not_zero, {
    let fixture = Fixture::new();
    fixture.backend.eight_bit.store(true, Ordering::Release);
    let m = Memory::new();
    let p = fixture.pcm(false);
    configure(p.as_ref(), &m, 3).unwrap();
    policy(p.as_ref(), &m, 1024, 256, 128, 64);
    run(p.write(0, &[7; 128])).unwrap();
    ioctl(p.as_ref(), &m, 0x42, 0, 0, 0).unwrap();
    let samples = fixture.backend.samples.lock().clone();
    assert!(samples[..128].iter().all(|b| *b == 7));
    assert!(samples[128..256].iter().all(|b| *b == 0x80));
    drop(p);
    // A null plane is silence too. This one starts by itself.
    let p = fixture.pcm(false);
    configure(p.as_ref(), &m, 4).unwrap();
    m.put(4096, &[0; 32]);
    let mut transfer = [0; 24];
    put64(&mut transfer, 8, 4096);
    put64(&mut transfer, 16, 16);
    m.put(2048, &transfer);
    ioctl(p.as_ref(), &m, 0x52, 1, 24, 2048).unwrap();
    let samples = fixture.backend.samples.lock().clone();
    assert!(samples[..64].iter().all(|b| *b == 0x80));
});

/// A card with controls of its own naming, as AC'97 codecs have.
#[derive(Debug)]
struct NamedMixer {
    values: IrqSafeSpinLock<[(i32, i32); 4]>,
    /// One control with a value for each of four speakers.
    quad: IrqSafeSpinLock<[i32; 4]>,
}
impl NamedMixer {
    const KINDS: [ControlKind; 5] = [
        ControlKind::NamedInteger,
        ControlKind::NamedSwitch,
        ControlKind::NamedEnum,
        ControlKind::NamedSwitch,
        ControlKind::NamedInteger,
    ];
    const SOURCES: [&'static str; 3] = ["Mic", "CD", "Line"];
}
impl PcmDevice for NamedMixer {
    fn open(&self, _: bool, _: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        Err(SoundError::NoSuchDevice)
    }
    fn controls(&self) -> Vec<ControlId> {
        (0..)
            .zip(Self::KINDS)
            .map(|(index, kind)| ControlId { index, kind })
            .collect()
    }
    fn control_wire(&self, id: ControlId) -> Option<ControlWire> {
        let name = match id.index {
            0 => "3D Control - Wide",
            1 => "Mix Playback Switch",
            2 => "Capture Source",
            3 => "Jack Detect",
            _ => "Quad Playback Volume",
        };
        Some(ControlWire {
            device: 0,
            index: 0,
            name: Some(name.into()),
            iface: (id.index == 3).then_some(0),
        })
    }
    fn control_info(&self, id: ControlId) -> Result<ControlInfo, SoundError> {
        Ok(ControlInfo {
            id,
            name: id.kind.name(),
            value_min: 0,
            value_max: [15, 1, 2, 1, 31][id.index as usize],
            step: 1,
            channels: [2, 2, 2, 1, 4][id.index as usize],
            is_boolean: id.kind == ControlKind::NamedSwitch,
            is_read_only: false,
        })
    }
    fn control_items(&self, _: ControlId) -> Vec<&'static str> {
        Self::SOURCES.to_vec()
    }
    fn has_fixed_tlv(&self, id: ControlId) -> bool {
        id.index == 0
    }
    fn control_tlv(&self, _: ControlId) -> Result<Vec<u32>, SoundError> {
        Ok(alloc::vec![1, 8, (-2250i32) as u32, 150])
    }
    fn get_control(&self, id: ControlId) -> Result<ControlValue, SoundError> {
        if id.index == 4 {
            return Ok(ControlValue::integers(&*self.quad.lock()));
        }
        let (left, right) = self.values.lock()[id.index as usize];
        Ok(ControlValue::Integer { left, right })
    }
    fn set_control(&self, id: ControlId, v: ControlValue) -> Result<(), SoundError> {
        if id.index == 4 {
            if v != ControlValue::integers(&[1, 2, 3, 31]) {
                return Err(SoundError::InvalidParams);
            }
            *self.quad.lock() = [1, 2, 3, 31];
            return Ok(());
        }
        let ControlValue::Integer { left, right } = v else {
            return Err(SoundError::InvalidParams);
        };
        self.values.lock()[id.index as usize] = (left, right);
        Ok(())
    }
    fn proc_files(&self) -> Vec<alloc::string::String> {
        alloc::vec!["codec97#0/ac97#0-0".into()]
    }
    fn proc_text(&self, name: &str) -> Option<alloc::string::String> {
        (name == "codec97#0/ac97#0-0").then(|| "a codec\n".into())
    }
}
test!(alsa_controls_a_card_names, {
    use narf_filesystem::FsInstance as _;
    let device = Arc::new(NamedMixer {
        values: IrqSafeSpinLock::new([(0, 0); 4]),
        quad: IrqSafeSpinLock::new([0; 4]),
    });
    let card = crate::register_hardware_card(
        crate::CardInfo {
            index: 0,
            driver: "alsa-test",
            id: "Named",
            name: "Named controls",
            playback_count: 1,
            capture_count: 0,
        },
        device.clone(),
    );
    let f = crate::devfs_bridge::SoundControlFile::new(card)
        .open_instance_checked(true)
        .unwrap()
        .unwrap();
    let m = Memory::new();
    let word = |at: usize| get32(&m.bytes.lock(), 1024 + at);
    // INFO by name: (type, access, count, max).
    let describe = |iface: u32, name: &str, item: u32| {
        let mut b = alloc::vec![0; 272];
        put32(&mut b, 4, iface);
        string(&mut b, 16, 44, name);
        put32(&mut b, 84, item);
        m.put(1024, &b);
        ctl(f.as_ref(), &m, 0x11, 272, 1024).map(|_| (word(64), word(68), word(72)))
    };
    assert_eq!(describe(2, "3D Control - Wide", 0), Ok((2, 3 | 0x10, 2)));
    assert_eq!(word(88), 15);
    assert_eq!(describe(2, "Mix Playback Switch", 0), Ok((1, 3, 2)));
    assert_eq!(describe(2, "Jack Detect", 0), Err(FsError::NotFound));
    assert_eq!(describe(0, "Jack Detect", 0), Ok((1, 3, 1)));
    // Item names, the last one for any number past it.
    for (item, name) in [(0, "Mic"), (2, "Line"), (9, "Line")] {
        assert_eq!(describe(2, "Capture Source", item), Ok((3, 3, 2)));
        assert_eq!((word(80), word(84)), (3, item.min(2)));
        let bytes = m.bytes.lock();
        assert_eq!(&bytes[1112..1112 + name.len()], name.as_bytes());
        assert_eq!(bytes[1112 + name.len()], 0);
    }
    // Two-channel values of each type.
    let write = |num: u32, fill: &dyn Fn(&mut [u8])| {
        let mut b = alloc::vec![0; 1224];
        put32(&mut b, 0, num);
        fill(&mut b);
        m.put(1024, &b);
        ctl(f.as_ref(), &m, 0x13, 1224, 1024)
    };
    let pair = |left: u64, right: u64| {
        move |b: &mut [u8]| {
            put64(b, 72, left);
            put64(b, 80, right);
        }
    };
    let items = |left: u32, right: u32| {
        move |b: &mut [u8]| {
            put32(b, 72, left);
            put32(b, 76, right);
        }
    };
    assert_eq!(write(1, &pair(15, 3)), Ok(0));
    assert_eq!(write(1, &pair(16, 3)), Err(FsError::InvalidData));
    assert_eq!(write(1, &pair(3, u64::MAX)), Err(FsError::InvalidData));
    assert_eq!(write(2, &pair(1, 0)), Ok(0));
    assert_eq!(write(2, &pair(2, 0)), Err(FsError::InvalidData));
    assert_eq!(write(3, &items(2, 1)), Ok(0));
    assert_eq!(write(3, &items(0, 3)), Err(FsError::InvalidData));
    // The second value of a one-channel control means nothing.
    assert_eq!(write(4, &pair(1, 77)), Ok(0));
    assert_eq!(*device.values.lock(), [(15, 3), (1, 0), (2, 1), (1, 1)]);
    let mut b = alloc::vec![0; 1224];
    put32(&mut b, 0, 3);
    m.put(1024, &b);
    assert_eq!(ctl(f.as_ref(), &m, 0x12, 1224, 1024), Ok(0));
    assert_eq!((word(72), word(76), word(80)), (2, 1, 0));
    // More than two channels: each has its value, and each is checked.
    assert_eq!(describe(2, "Quad Playback Volume", 0), Ok((2, 3, 4)));
    let each = |values: [u64; 4]| {
        move |b: &mut [u8]| {
            for (at, value) in (72..).step_by(8).zip(values) {
                put64(b, at, value);
            }
        }
    };
    assert_eq!(write(5, &each([1, 2, 3, 32])), Err(FsError::InvalidData));
    assert_eq!(*device.quad.lock(), [0; 4]);
    assert_eq!(write(5, &each([1, 2, 3, 31])), Ok(0));
    let mut b = alloc::vec![0; 1224];
    put32(&mut b, 0, 5);
    m.put(1024, &b);
    assert_eq!(ctl(f.as_ref(), &m, 0x12, 1224, 1024), Ok(0));
    assert_eq!([72, 80, 88, 96, 104].map(word), [1, 2, 3, 31, 0]);
    // The dB scale reads back; the switch has none.
    let tlv = |num: u32| {
        let mut b = [0; 8];
        put32(&mut b, 0, num);
        put32(&mut b, 4, 64);
        m.put(1024, &b);
        ctl(f.as_ref(), &m, 0x1a, 8, 1024)
    };
    assert_eq!(tlv(1), Ok(0));
    assert_eq!((word(8), word(12), word(20)), (1, 8, 150));
    assert_eq!(tlv(2), Err(FsError::NoDeviceAddress));
    // Its own files in /proc/asound, and no HDA codec dump.
    let dir = narf_filesystem::procfs::ProcFs
        .root()
        .lookup_dir("asound")
        .and_then(|d| d.lookup_dir(&alloc::format!("card{card}")))
        .unwrap();
    assert!(dir.lookup("codec#0").is_none());
    let file = dir
        .lookup_dir("codec97#0")
        .and_then(|d| d.lookup("ac97#0-0"))
        .unwrap();
    let mut text = [0; 32];
    assert_eq!(run(file.read(0, &mut text)), Ok(8));
    assert_eq!(&text[..8], b"a codec\n");
    drop(f);
    crate::unregister_hardware_card(card);
});

/// 96 kHz in stereo, and four channels at 48 kHz only.
#[derive(Debug)]
struct DoubleRate;
impl PcmDevice for DoubleRate {
    fn open(&self, _: bool, _: u32) -> Result<Box<dyn PcmHardware>, SoundError> {
        Err(SoundError::NoSuchDevice)
    }
    fn capabilities(&self, _: bool) -> PcmCapabilities {
        PcmCapabilities {
            rates: alloc::vec![SampleRate::R48000, SampleRate::R96000],
            channels: alloc::vec![ChannelCount::Stereo, ChannelCount::Quad],
            // As many frames in either case, of four bytes or of eight.
            period_bytes: (256, 512),
            buffer_bytes: (1024, 2048),
            ..PcmCapabilities::fixed(defaults())
        }
    }
    fn supports(&self, _: bool, _: u32, params: &HwParams) -> bool {
        params.rate == SampleRate::R48000 || params.channels == ChannelCount::Stereo
    }
}
test!(alsa_refine_drops_unsupported_combinations, {
    let refine = |rate: u32, channels: u32| {
        let mut b = any_params(3);
        // Intervals 2 (channels) and 3 (rate).
        for (interval, value) in [(2, channels), (3, rate)] {
            if value != 0 {
                put32(&mut b, 260 + interval * 12, value);
                put32(&mut b, 264 + interval * 12, value);
            }
        }
        let caps = DoubleRate.capabilities(false);
        params::refine(
            &mut b,
            &caps,
            false,
            true,
            &|p| DoubleRate.supports(false, 0, p),
            &|p| (p.rate == SampleRate::R96000).then_some(12),
        )
        .map(|_| {
            assert_eq!(get32(&b, 524), if rate == 96000 { 12 } else { 16 });
            let range = |i: usize| (get32(&b, 260 + i * 12), get32(&b, 264 + i * 12));
            (range(2), range(3))
        })
    };
    assert_eq!(refine(0, 0), Ok(((2, 4), (48000, 96000))));
    assert_eq!(refine(96000, 0), Ok(((2, 2), (96000, 96000))));
    assert_eq!(refine(0, 4), Ok(((4, 4), (48000, 48000))));
    assert!(refine(96000, 4).is_err());
});

// Hardware that counts bytes allows a number of frames that depends on what a
// frame is (Linux: snd_pcm_hardware.period_bytes_{min,max}).
test!(alsa_refine_limits_a_period_in_bytes, {
    let caps = PcmCapabilities {
        channels: alloc::vec![ChannelCount::Mono, ChannelCount::Stereo],
        period_frames: (16, 4096),
        period_bytes: (64, 8192),
        buffer_bytes: (64, 65536),
        ..PcmCapabilities::fixed(defaults())
    };
    for (channels, period_size) in [(0, (16, 4096)), (1, (32, 4096)), (2, (16, 2048))] {
        let mut b = any_params(3);
        if channels != 0 {
            put32(&mut b, 260 + 2 * 12, channels);
            put32(&mut b, 264 + 2 * 12, channels);
        }
        assert_eq!(
            params::refine(&mut b, &caps, false, true, &|_| true, &|_| None),
            Ok(None)
        );
        let range = |i: usize| (get32(&b, 260 + i * 12), get32(&b, 264 + i * 12));
        assert_eq!(range(5), period_size);
        assert_eq!(range(6), (64, 8192));
    }
});

// Linux open(2) reserves the substream and no more: the ES1370, for one, has
// no 48 kHz, and a clock that two of its streams share. The parameters come
// with HW_PARAMS, or from the first write of a program that does not know
// about any.
test!(alsa_open_leaves_the_parameters_alone, {
    let fixture = Fixture::new();
    let backend = &fixture.backend;
    backend.odd_default.store(true, Ordering::Release);
    let m = Memory::new();
    for capture in [false, true] {
        let p = fixture.pcm(capture);
        assert_eq!(backend.configured.swap(0, Ordering::AcqRel), 0);
        configure(&*p, &m, 3).unwrap();
        assert_eq!(backend.configured.swap(0, Ordering::AcqRel), 1);
    }
    let plain = fixture.pcm(false);
    assert_eq!(run(plain.write(0, &[1; 64])), Err(FsError::InvalidData));
    backend.odd_default.store(false, Ordering::Release);
    assert_eq!(run(plain.write(0, &[1; 64])), Ok(64));
    assert_eq!(run(plain.write(0, &[1; 64])), Ok(64));
    assert_eq!(backend.configured.load(Ordering::Acquire), 1);
});

test!(alsa_card_id_from_short_name, {
    for (name, id) in [
        ("Intel 82801AA-ICH", "I82801AAICH"),
        ("Intel ICH6", "ICH6"),
        ("NVidia nForce2", "nForce2"),
        ("Ensoniq AudioPCI", "AudioPCI"),
        ("4Front", "D4Front"),
        ("A card (with no word)", "word"),
    ] {
        assert_eq!(crate::card_id_from_name(name), id);
    }
});

test!(alsa_ctl_hwdep_rawmidi_info_enxio_not_enotty, {
    // Linux sound/core/{hwdep,rawmidi}.c control ioctls: HWDEP_INFO
    // (_IOR('U', 0x21, struct snd_hwdep_info), 220 bytes) and
    // RAWMIDI_INFO (_IOWR('U', 0x41, struct snd_rawmidi_info), 268
    // bytes) return -ENXIO for a device that does not exist. NARF has
    // no hwdep/rawmidi devices, so NEXT_DEVICE reports -1 and INFO
    // must miss with ENXIO (NoDeviceAddress), never ENOTTY (-25).
    let fixture = Fixture::new();
    let c = fixture.control();
    let m = Memory::new();
    for nr in [0x20u8, 0x40, 0x43] {
        m.put(1024, &(-1i32).to_ne_bytes());
        assert_eq!(ctl(c.as_ref(), &m, nr, 4, 1024), Ok(0));
        assert_eq!(get32(&m.bytes.lock(), 1024), u32::MAX);
    }
    assert_eq!(
        run(c.ioctl_user(command(b'U', 0x21, 2, 220), 1024, &m)),
        Err(FsError::NoDeviceAddress)
    );
    assert_eq!(
        ctl(c.as_ref(), &m, 0x41, 268, 1024),
        Err(FsError::NoDeviceAddress)
    );
    // A malformed request word is still ENOTTY without touching arg.
    assert_eq!(
        run(c.ioctl_user(command(b'U', 0x21, 2, 219), 0, &m)),
        Ok((-25i64) as u64)
    );
    // The device field is read first, as Linux get_user does: a bad
    // pointer is EFAULT, not ENXIO.
    assert_eq!(
        run(c.ioctl_user(command(b'U', 0x21, 2, 220), 0, &m)),
        Err(FsError::BadAddress)
    );
});

// `/dev/snd` runs in the audio domain, and the process keeps the mapping: it
// ends in `munmap` or at exit, with the rights of a system call.
test!(alsa_pcm_mapping_is_shared_memory, {
    use narf_lib::id::DomainId;
    use narf_scheduler::domain_scope::BuiltinDomainScope;

    let fixture = Fixture::new();
    let _caller = BuiltinDomainScope::enter(DomainId::USERSPACE_K);
    let f = fixture.pcm(false);
    let m = Memory::new();
    {
        // As the syscall layer calls a file of that domain.
        let _instance = BuiltinDomainScope::enter(f.ioctl_domain());
        configure(f.as_ref(), &m, 0).unwrap();
    }
    let backing = f.mmap_backing(0, 4096).unwrap();
    assert!(narf_memory::is_shared(backing.frames.as_slice()));
    assert!(narf_memory::is_shared(
        &**backing.lifetime.as_ref().unwrap()
    ));
    let frames = f.mmap_frames(0, 4096).unwrap();
    assert!(narf_memory::is_shared(frames.as_slice()));
    assert_eq!(frames, backing.frames);
    drop(f);
    drop(backing);
});
