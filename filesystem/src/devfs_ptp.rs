// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux /dev/ptpN character devices backed by the precision-clock registry.
use crate::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use narf_lib::tcb_arena::TcbArc;

#[derive(Debug)]
pub struct PtpFile {
    pub index: u32,
    clock: Arc<dyn narf_time::phc::HardwareClock>,
    /// The registered clock's state (pins, event queues) and this
    /// descriptor's external-timestamp queue (Linux `ptp_open`).
    handle: Option<(narf_time::phc::ClockHandle, Arc<narf_time::phc::EventQueue>)>,
}
fn lookup(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let index = name.strip_prefix("ptp")?.parse().ok()?;
    PtpFile::open(index).map(|f| f as TcbArc<dyn FileOps>)
}
impl PtpFile {
    pub fn open(index: u32) -> Option<TcbArc<Self>> {
        let handle = narf_time::phc::open(index)?;
        let events = handle.subscribe();
        Some(TcbArc::new(Self {
            index,
            clock: handle.clock().clone(),
            handle: Some((handle, events)),
        }))
    }
}

impl PtpFile {
    /// The registered clock behind this descriptor (aux functions need
    /// its registry state).
    fn ptp(&self) -> Result<&narf_time::phc::ClockHandle, FsError> {
        self.handle
            .as_ref()
            .map(|(h, _)| h)
            .ok_or(FsError::Unsupported)
    }
    fn events(&self) -> Result<&narf_time::phc::EventQueue, FsError> {
        self.handle
            .as_ref()
            .map(|(_, q)| q.as_ref())
            .ok_or(FsError::InvalidPath)
    }
}

fn enumerate() -> Vec<(alloc::string::String, FileType)> {
    narf_time::phc::indices()
        .into_iter()
        .map(|i| (alloc::format!("ptp{i}"), FileType::Special))
        .collect()
}
pub fn register() {
    crate::devfs::register_provider(crate::devfs::DeviceProvider {
        name: "ptp",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}
fn error(e: i32) -> FsError {
    match e {
        1 => FsError::OperationNotPermitted,
        13 => FsError::PermissionDenied,
        14 => FsError::BadAddress,
        19 => FsError::NoDevice,
        22 => FsError::InvalidPath,
        16 => FsError::Busy,
        34 => FsError::OutOfRange,
        95 => FsError::Unsupported,
        _ => FsError::Io(narf_block::BlockError::IOError),
    }
}
fn word(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
}
/// `struct ptp_clock_time` at `at`.
fn clock_time(b: &[u8], at: usize) -> narf_time::phc::PtpTime {
    narf_time::phc::PtpTime {
        sec: i64::from_ne_bytes(b[at..at + 8].try_into().unwrap()),
        nsec: word(b, at + 8),
    }
}
/// `struct ptp_pin_desc` (96 bytes): name[64], index, func, chan, rsv[5].
fn pin_bytes(p: &narf_time::phc::PinDesc) -> [u8; 96] {
    let mut out = [0u8; 96];
    out[..64].copy_from_slice(&p.name);
    out[64..68].copy_from_slice(&p.index.to_ne_bytes());
    out[68..72].copy_from_slice(&p.func.to_ne_bytes());
    out[72..76].copy_from_slice(&p.chan.to_ne_bytes());
    out
}
/// `CAP_SYS_TIME`.
const CAP_SYS_TIME: u32 = 25;
/// Linux `ptp_read`: waits until this descriptor's queue has an event or the
/// clock went away (`ptp->defunct`).
struct EventWait<'a>(&'a narf_time::phc::EventQueue);
impl core::future::Future for EventWait<'_> {
    type Output = Result<(), FsError>;
    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        let q = self.0;
        let ready = |q: &narf_time::phc::EventQueue| {
            if q.defunct() {
                Some(Err(FsError::NoDevice))
            } else if !q.is_empty() {
                Some(Ok(()))
            } else {
                None
            }
        };
        if let Some(r) = ready(q) {
            return core::task::Poll::Ready(r);
        }
        q.register_waker(cx.waker());
        match ready(q) {
            Some(r) => core::task::Poll::Ready(r),
            None => core::task::Poll::Pending,
        }
    }
}
fn timestamp(out: &mut [u8], offset: usize, ns: u64) {
    out[offset..offset + 8].copy_from_slice(&((ns / 1_000_000_000) as i64).to_ne_bytes());
    out[offset + 8..offset + 12].copy_from_slice(&((ns % 1_000_000_000) as u32).to_ne_bytes());
}
fn wall_ns() -> u64 {
    let w = narf_time::now_wall();
    (w.secs.max(0) as u64).saturating_mul(1_000_000_000) + u64::from(w.nanos)
}
impl FileOps for PtpFile {
    /// Linux `ptp_read`: whole `struct ptp_extts_event`s (32 bytes; any
    /// other multiple is -EINVAL), at most `PTP_BUF_TIMESTAMPS` (30) per
    /// call, blocking until one is queued (Linux ignores O_NONBLOCK here).
    fn read<'a>(&'a self, _: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            Box::pin(async move {
                let (_, q) = self.handle.as_ref().ok_or(FsError::InvalidPath)?;
                if buf.len() % 32 != 0 {
                    return Err(FsError::InvalidPath);
                }
                let max = buf.len().min(30 * 32) / 32;
                EventWait(q).await?;
                let events = q.pop(max);
                for (i, ev) in events.iter().enumerate() {
                    let out = &mut buf[i * 32..i * 32 + 32];
                    out.fill(0);
                    out[..8].copy_from_slice(&ev.t.sec.to_ne_bytes());
                    out[8..12].copy_from_slice(&ev.t.nsec.to_ne_bytes());
                    out[16..20].copy_from_slice(&ev.index.to_ne_bytes());
                    out[20..24].copy_from_slice(&ev.flags.to_ne_bytes());
                }
                Ok(events.len() * 32)
            })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn write<'a>(&'a self, _: u64, _: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async { Err(FsError::Unsupported) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }
    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        crate::devfs::linux_makedev(247, self.index)
    }
    fn hardware_clock(&self) -> Option<Arc<dyn narf_time::phc::HardwareClock>> {
        Some(self.clock.clone())
    }
    fn ptp_clock(&self) -> Option<narf_time::phc::ClockHandle> {
        self.handle.as_ref().map(|(h, _)| h.clone())
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        user: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            if (cmd >> 8) & 255 != b'=' as u32 {
                return Err(FsError::Unsupported);
            }
            use narf_time::phc;
            // `ptp_ioctl`: these need a writable descriptor (-EACCES).
            let writes = matches!(
                cmd,
                0x40103d02
                    | 0x40103d0b
                    | 0x40383d03
                    | 0x40383d0c
                    | 0x40043d04
                    | 0x40043d0d
                    | 0x40603d07
                    | 0x40603d10
            );
            if writes && !user.writable() {
                return Err(FsError::PermissionDenied);
            }
            match cmd {
                0x80503d01 | 0x80503d0a => {
                    // `ptp_clock_getcaps`.
                    let caps = self.handle.as_ref().map_or(
                        phc::ClockCaps {
                            max_adj: self.clock.max_adjust_ppb(),
                            ..phc::ClockCaps::default()
                        },
                        |(h, _)| h.caps(),
                    );
                    let mut out = [0u8; 80];
                    out[..4].copy_from_slice(&caps.max_adj.to_ne_bytes());
                    out[8..12].copy_from_slice(&caps.n_ext_ts.to_ne_bytes());
                    out[12..16].copy_from_slice(&caps.n_per_out.to_ne_bytes());
                    out[16..20].copy_from_slice(&i32::from(caps.pps).to_ne_bytes());
                    out[20..24].copy_from_slice(&caps.n_pins.to_ne_bytes());
                    // cross_timestamping (24) stays 0; adjust_phase (28)
                    // and max_phase_adj (32).
                    out[28..32].copy_from_slice(&i32::from(caps.adjust_phase).to_ne_bytes());
                    out[32..36].copy_from_slice(&caps.max_phase_adj.to_ne_bytes());
                    user.write(arg, &out)?;
                    Ok(0)
                }
                0x40103d02 | 0x40103d0b => {
                    // `ptp_extts_request`: struct ptp_extts_request
                    // { index, flags, rsv[2] }.
                    let mut rq = [0u8; 16];
                    user.read(arg, &mut rq)?;
                    self.ptp()?
                        .extts_request(
                            cmd == 0x40103d0b,
                            word(&rq, 0),
                            word(&rq, 4),
                            [word(&rq, 8), word(&rq, 12)],
                        )
                        .map_err(error)?;
                    Ok(0)
                }
                0x40383d03 | 0x40383d0c => {
                    // `ptp_perout_request`: start/phase @0, period @16,
                    // index @32, flags @36, on/rsv @40.
                    let mut rq = [0u8; 56];
                    user.read(arg, &mut rq)?;
                    let request = phc::PerOutRequest {
                        index: word(&rq, 32),
                        flags: word(&rq, 36),
                        start: clock_time(&rq, 0),
                        period: clock_time(&rq, 16),
                        on: clock_time(&rq, 40),
                    };
                    let rsv = rq[40..56].iter().any(|b| *b != 0);
                    self.ptp()?
                        .perout_request(cmd == 0x40383d0c, request, rsv)
                        .map_err(error)?;
                    Ok(0)
                }
                0x40043d04 | 0x40043d0d => {
                    // `ptp_enable_pps`: the argument is the value itself.
                    if !user.capable(CAP_SYS_TIME) {
                        return Err(FsError::OperationNotPermitted);
                    }
                    self.ptp()?.enable_pps(arg != 0).map_err(error)?;
                    Ok(0)
                }
                0xc0603d06 | 0xc0603d0f | 0x40603d07 | 0x40603d10 => {
                    // `ptp_pin_getfunc` / `ptp_pin_setfunc`.
                    let mut pd = [0u8; 96];
                    user.read(arg, &mut pd)?;
                    if matches!(cmd, 0xc0603d0f | 0x40603d10) && pd[76..96].iter().any(|b| *b != 0)
                    {
                        return Err(FsError::InvalidPath);
                    }
                    let pin = word(&pd, 64);
                    if cmd & 0xff == 0x06 || cmd & 0xff == 0x0f {
                        let desc = self.ptp()?.pin_get(pin).map_err(error)?;
                        user.write(arg, &pin_bytes(&desc))?;
                    } else {
                        self.ptp()?
                            .pin_set(pin, word(&pd, 68), word(&pd, 72))
                            .map_err(error)?;
                    }
                    Ok(0)
                }
                0x3d13 => {
                    // PTP_MASK_CLEAR_ALL.
                    self.events()?.mask_clear_all();
                    Ok(0)
                }
                0x40043d14 => {
                    // PTP_MASK_EN_SINGLE.
                    let mut ch = [0u8; 4];
                    user.read(arg, &mut ch)?;
                    self.events()?
                        .mask_enable(u32::from_ne_bytes(ch))
                        .map_err(error)?;
                    Ok(0)
                }
                0x43403d05 | 0xc4c03d09 | 0x43403d0e | 0xc4c03d12 => {
                    let mut header = [0u8; 16];
                    user.read(arg, &mut header)?;
                    let n = u32::from_ne_bytes(header[..4].try_into().unwrap()) as usize;
                    if n > 25 {
                        return Err(FsError::InvalidPath);
                    }
                    let extended = matches!(cmd & 255, 9 | 18);
                    let mut out = vec![0u8; if extended { 1216 } else { 832 }];
                    out[..16].copy_from_slice(&header);
                    for i in 0..n {
                        let before = wall_ns();
                        let device = self.clock.read_ns().map_err(error)?;
                        let after = wall_ns();
                        if extended {
                            timestamp(&mut out, 16 + i * 48, before);
                            timestamp(&mut out, 32 + i * 48, device);
                            timestamp(&mut out, 48 + i * 48, after);
                        } else {
                            timestamp(&mut out, 16 + i * 32, before);
                            timestamp(&mut out, 32 + i * 32, device);
                            timestamp(&mut out, 48 + i * 32, after);
                        }
                    }
                    user.write(arg, &out)?;
                    Ok(0)
                }
                _ => Err(FsError::Unsupported),
            }
        })
    }
}

mod tests {
    use super::*;
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::sync::IrqSafeSpinLock;
    #[derive(Debug)]
    struct Clock;
    impl narf_time::phc::HardwareClock for Clock {
        fn read_ns(&self) -> Result<u64, i32> {
            Ok(7_000_000_123)
        }
        fn set_ns(&self, _: u64) -> Result<(), i32> {
            Ok(())
        }
        fn adjust(&self, _: i64, _: i32) -> Result<(), i32> {
            Ok(())
        }
        fn max_adjust_ppb(&self) -> u32 {
            62_499_999
        }
    }
    struct User {
        input: [u8; 16],
        output: IrqSafeSpinLock<Vec<u8>>,
    }
    impl IoctlContext for User {
        fn read(&self, _: u64, b: &mut [u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            b.copy_from_slice(&self.input[..b.len()]);
            Ok(())
        }
        fn write(&self, _: u64, b: &[u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            *self.output.lock() = b.to_vec();
            Ok(())
        }
        fn nonblocking(&self) -> bool {
            false
        }
    }
    fn poll<F: Future>(f: F) -> Option<F::Output> {
        let mut f = pin!(f);
        let mut c = Context::from_waker(Waker::noop());
        match f.as_mut().poll(&mut c) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }
    fn smoke_ptp_ioctl_sizes_and_samples() -> TestResult {
        let file = PtpFile {
            index: 0,
            clock: Arc::new(Clock),
            handle: None,
        };
        let mut user = User {
            input: [0; 16],
            output: IrqSafeSpinLock::new(Vec::new()),
        };
        if !matches!(poll(file.ioctl_user(0x80503d01, 1, &user)), Some(Ok(0)))
            || user.output.lock().len() != 80
        {
            return TestResult::Fail("PTP caps size mismatch");
        }
        user.input[..4].copy_from_slice(&2u32.to_ne_bytes());
        if !matches!(poll(file.ioctl_user(0xc4c03d12, 1, &user)), Some(Ok(0))) {
            return TestResult::Fail("PTP extended offset failed");
        }
        {
            let out = user.output.lock();
            if out.len() != 1216
                || i64::from_ne_bytes(out[32..40].try_into().unwrap()) != 7
                || u32::from_ne_bytes(out[40..44].try_into().unwrap()) != 123
            {
                return TestResult::Fail("PTP clock sample layout wrong");
            }
        }
        user.input[..4].copy_from_slice(&26u32.to_ne_bytes());
        if !matches!(
            poll(file.ioctl_user(0xc4c03d12, 1, &user)),
            Some(Err(FsError::InvalidPath))
        ) {
            return TestResult::Fail("PTP sample count not bounded");
        }
        if !matches!(
            poll(file.ioctl_user(0x80043d01, 1, &user)),
            Some(Err(FsError::Unsupported))
        ) {
            return TestResult::Fail("wrong PTP ioctl size accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem", smoke_ptp_ioctl_sizes_and_samples);

    /// An Atlantic-shaped clock: one PEROUT pin, one EXTTS pin.
    #[derive(Debug)]
    struct Aux(IrqSafeSpinLock<Vec<(narf_time::phc::ClockRequest, bool)>>);
    impl narf_time::phc::HardwareClock for Aux {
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
        fn n_ext_ts(&self) -> u32 {
            1
        }
        fn n_per_out(&self) -> u32 {
            1
        }
        fn pin_config(&self) -> Vec<narf_time::phc::PinDesc> {
            alloc::vec![
                narf_time::phc::PinDesc::new("AQ_GPIO0", 0, narf_time::phc::PTP_PF_PEROUT, 0),
                narf_time::phc::PinDesc::new("AQ_GPIO1", 1, narf_time::phc::PTP_PF_EXTTS, 0),
            ]
        }
        fn enable(&self, rq: &narf_time::phc::ClockRequest, on: bool) -> Result<(), i32> {
            self.0.lock().push((*rq, on));
            Ok(())
        }
    }
    struct Req {
        input: Vec<u8>,
        output: IrqSafeSpinLock<Vec<u8>>,
        writable: bool,
    }
    impl IoctlContext for Req {
        fn read(&self, _: u64, b: &mut [u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            b.copy_from_slice(&self.input[..b.len()]);
            Ok(())
        }
        fn write(&self, _: u64, b: &[u8]) -> Result<(), FsError> {
            narf_lib::context::might_fault();
            *self.output.lock() = b.to_vec();
            Ok(())
        }
        fn nonblocking(&self) -> bool {
            false
        }
        fn writable(&self) -> bool {
            self.writable
        }
        fn capable(&self, _: u32) -> bool {
            true
        }
    }
    fn smoke_ptp_aux_ioctls_and_extts_read() -> TestResult {
        let clock = Arc::new(Aux(IrqSafeSpinLock::new(Vec::new())));
        let index = narf_time::phc::register(clock.clone());
        let result = (|| {
            let file = PtpFile::open(index).ok_or("open failed")?;
            let req = |input: Vec<u8>, writable| Req {
                input,
                output: IrqSafeSpinLock::new(Vec::new()),
                writable,
            };
            // GETCAPS: n_ext_ts / n_per_out / n_pins.
            let caps = req(Vec::new(), false);
            if !matches!(poll(file.ioctl_user(0x80503d01, 1, &caps)), Some(Ok(0))) {
                return Err("GETCAPS failed");
            }
            {
                let out = caps.output.lock();
                let w = |at: usize| u32::from_ne_bytes(out[at..at + 4].try_into().unwrap());
                if w(8) != 1 || w(12) != 1 || w(20) != 2 {
                    return Err("GETCAPS aux counts wrong");
                }
            }
            // EXTTS_REQUEST (v1) enable on channel 0; read-only fd -EACCES.
            let mut rq = alloc::vec![0u8; 16];
            rq[4..8].copy_from_slice(&(narf_time::phc::PTP_ENABLE_FEATURE).to_ne_bytes());
            if !matches!(
                poll(file.ioctl_user(0x40103d02, 1, &req(rq.clone(), false))),
                Some(Err(FsError::PermissionDenied))
            ) {
                return Err("EXTTS on a read-only fd accepted");
            }
            if !matches!(
                poll(file.ioctl_user(0x40103d02, 1, &req(rq, true))),
                Some(Ok(0))
            ) || clock.0.lock().last()
                != Some(&(
                    narf_time::phc::ClockRequest::ExtTs {
                        index: 0,
                        flags: narf_time::phc::PTP_ENABLE_FEATURE,
                    },
                    true,
                ))
            {
                return Err("EXTTS_REQUEST did not reach enable");
            }
            // PEROUT_REQUEST: start 10 s, period 1 s on channel 0.
            let mut po = alloc::vec![0u8; 56];
            po[0..8].copy_from_slice(&10i64.to_ne_bytes());
            po[16..24].copy_from_slice(&1i64.to_ne_bytes());
            if !matches!(
                poll(file.ioctl_user(0x40383d03, 1, &req(po, true))),
                Some(Ok(0))
            ) {
                return Err("PEROUT_REQUEST failed");
            }
            // PIN_GETFUNC reports the table; GETFUNC2 refuses rsv bytes.
            let mut pd = alloc::vec![0u8; 96];
            pd[64..68].copy_from_slice(&1u32.to_ne_bytes());
            let get = req(pd.clone(), false);
            if !matches!(poll(file.ioctl_user(0xc0603d06, 1, &get)), Some(Ok(0))) {
                return Err("PIN_GETFUNC failed");
            }
            if get.output.lock()[68..72] != narf_time::phc::PTP_PF_EXTTS.to_ne_bytes()
                || get.output.lock()[..8] != *b"AQ_GPIO1"
            {
                return Err("PIN_GETFUNC descriptor wrong");
            }
            pd[80] = 1;
            if !matches!(
                poll(file.ioctl_user(0xc0603d0f, 1, &req(pd, false))),
                Some(Err(FsError::InvalidPath))
            ) {
                return Err("PIN_GETFUNC2 accepted reserved bytes");
            }
            // read(2): a driver EXTTS event arrives as ptp_extts_event.
            narf_time::phc::clock_event(
                index,
                narf_time::phc::ClockEvent::ExtTs {
                    index: 0,
                    timestamp_ns: 3_000_000_005,
                },
            );
            let mut buf = alloc::vec![0u8; 64];
            match poll(file.read(0, &mut buf)) {
                Some(Ok(32)) => {}
                _ => return Err("read did not return one event"),
            }
            if i64::from_ne_bytes(buf[..8].try_into().unwrap()) != 3
                || u32::from_ne_bytes(buf[8..12].try_into().unwrap()) != 5
                || u32::from_ne_bytes(buf[20..24].try_into().unwrap())
                    != narf_time::phc::PTP_EXTTS_EVENT_VALID
            {
                return Err("ptp_extts_event layout wrong");
            }
            let mut odd = alloc::vec![0u8; 31];
            if !matches!(
                poll(file.read(0, &mut odd)),
                Some(Err(FsError::InvalidPath))
            ) {
                return Err("partial event read accepted");
            }
            if poll(file.read(0, &mut buf)).is_some() {
                return Err("read without an event did not block");
            }
            Ok(())
        })();
        narf_time::phc::unregister(index);
        match result {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("filesystem", smoke_ptp_aux_ioctls_and_extts_read);
}
