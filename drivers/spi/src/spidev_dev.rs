// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! spidev devfs wiring: `/dev/spidev<B>.0` per registered SPI bus.
//!
//! The codec in [`crate::spidev`] decoded the UAPI; this is the
//! node behind it (tracker #3755). Bus number `B` is the bus's
//! index in the registry snapshot, chip-select 0 only: the
//! registry does not publish per-bus CS counts, so enumerating
//! further chip-selects would fabricate devices. Major 153 is
//! Linux's spidev major (`Documentation/admin-guide/devices.txt`);
//! minor is the bus index.
//!
//! Per-open state mirrors `spidev_data`: mode bits, bits per word
//! and max speed, set through the `SPI_IOC_RD/WR_*` ioctls and
//! applied (`set_mode`/`set_freq`/`set_cs`) before each message.
//! Mode bits the `SpiBus` contract cannot express (CS_HIGH,
//! THREE_WIRE, LOOP, dual/quad/octal, ...) refuse with
//! `-EOPNOTSUPP` instead of being silently ignored; CPOL/CPHA and
//! LSB_FIRST are stored, LSB_FIRST has no bus knob and is refused
//! at write time too. `read`/`write` are one full-duplex transfer,
//! as in Linux `spidev_read`/`spidev_write`.
//!
//! Capability gate (NARF policy, as i2c-dev): opening requires
//! `CAP_SYS_RAWIO` — a spidev descriptor reaches every device on
//! the bus with no kernel driver in between. Opening a chip select whose
//! device has a driver ([`crate::client`]) fails with `EBUSY`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};
use narf_lib::sync::IrqSafeSpinLock;

use crate::spidev::{
    self, mode, spi_ioc_message_len, spi_mode_of, validate_mode, SPI_IOC_RD_BITS_PER_WORD,
    SPI_IOC_RD_LSB_FIRST, SPI_IOC_RD_MAX_SPEED_HZ, SPI_IOC_RD_MODE, SPI_IOC_RD_MODE32,
    SPI_IOC_TRANSFER_SIZE, SPI_IOC_WR_BITS_PER_WORD, SPI_IOC_WR_LSB_FIRST, SPI_IOC_WR_MAX_SPEED_HZ,
    SPI_IOC_WR_MODE, SPI_IOC_WR_MODE32,
};
use crate::{SpiBus, SpiError};

/// Linux spidev char major.
pub const SPIDEV_MAJOR: u32 = 153;
/// `CAP_SYS_RAWIO` (include/uapi/linux/capability.h).
const CAP_SYS_RAWIO: u32 = 17;
/// Largest single transfer buffer copied through the kernel (`bufsiz`).
const MAX_TRANSFER: usize = 4096;

const EINVAL: i32 = 22;
const EFAULT: i32 = 14;
const EIO: i32 = 5;
const ESHUTDOWN: i32 = 108;
const EOPNOTSUPP: i32 = 95;

/// Install the devfs provider. Idempotent; called from the SPI
/// initcalls so nodes appear as buses register (lookup and
/// enumeration read the live registry).
pub fn init() {
    narf_filesystem::devfs::register_provider(narf_filesystem::devfs::DeviceProvider {
        name: "spidev",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

fn parse_name(name: &str) -> Option<usize> {
    let rest = name.strip_prefix("spidev")?;
    let (bus, cs) = rest.split_once('.')?;
    if cs != "0" {
        return None;
    }
    let nr: usize = bus.parse().ok()?;
    if format!("spidev{nr}.0") != name {
        return None;
    }
    Some(nr)
}

fn lookup(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let nr = parse_name(name)?;
    let bus = crate::registry::list().into_iter().nth(nr)?;
    Some(TcbArc::new(SpidevNode { bus, nr }))
}

/// Test-only: the node devfs would hand out for `name`.
#[doc(hidden)]
pub fn __node_for_test(name: &str) -> Option<TcbArc<dyn FileOps>> {
    lookup(name)
}

fn enumerate() -> Vec<(String, FileType)> {
    (0..crate::registry::list().len())
        .map(|nr| (format!("spidev{nr}.0"), FileType::Special))
        .collect()
}

#[derive(Debug)]
struct SpidevNode {
    bus: Arc<dyn SpiBus>,
    nr: usize,
}

impl SpidevNode {
    fn rdev(&self) -> u64 {
        narf_filesystem::devfs::linux_makedev(SPIDEV_MAJOR, self.nr as u32)
    }
    fn stat(&self) -> Stat {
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
}

impl FileOps for SpidevNode {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }
    fn stat(&self) -> Stat {
        SpidevNode::stat(self)
    }
    fn rdev(&self) -> u64 {
        SpidevNode::rdev(self)
    }
    fn ino(&self) -> u64 {
        narf_filesystem::devfs::char_device_inode(SpidevNode::rdev(self))
    }
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if !narf_filesystem::caller_capable(CAP_SYS_RAWIO) {
            return Err(FsError::OperationNotPermitted);
        }
        // Linux makes a spidev node only for a device the spidev driver is
        // bound to. This one exists for every bus, so it steps aside when
        // another driver has the chip select.
        if crate::client::find_client(self.bus.name(), 0).is_some_and(|c| c.driver().is_some()) {
            return Err(FsError::Busy);
        }
        Ok(Some(TcbArc::new(SpidevFile {
            bus: self.bus.clone(),
            lock: crate::registry::entry(self.bus.name())
                .map(|(_, lock)| lock)
                .unwrap_or_default(),
            nr: self.nr,
            state: IrqSafeSpinLock::new(State::default()),
        })))
    }
}

/// Per-open `spidev_data` settings.
#[derive(Clone, Copy, Debug)]
struct State {
    mode_bits: u32,
    bits_per_word: u8,
    max_speed_hz: u32,
}

impl Default for State {
    fn default() -> Self {
        // Linux defaults: mode 0, 8 bits per word, speed unset
        // (controller default until WR_MAX_SPEED_HZ).
        Self {
            mode_bits: 0,
            bits_per_word: 8,
            max_speed_hz: 0,
        }
    }
}

#[derive(Debug)]
struct SpidevFile {
    bus: Arc<dyn SpiBus>,
    lock: Arc<crate::registry::BusLock>,
    nr: usize,
    state: IrqSafeSpinLock<State>,
}

fn spi_errno(e: SpiError) -> i32 {
    match e {
        SpiError::InvalidCs | SpiError::FrequencyOutOfRange | SpiError::BufferTooLarge => EINVAL,
        SpiError::Suspended => ESHUTDOWN,
        _ => EIO,
    }
}

impl SpidevFile {
    /// Apply per-open settings and run one full-duplex transfer.
    fn transfer(&self, tx: &mut [u8], rx: &mut [u8]) -> Result<(), i32> {
        let state = *self.state.lock();
        let _bus = self.lock.lock();
        self.bus.set_cs(0).map_err(spi_errno)?;
        self.bus
            .set_mode(spi_mode_of(state.mode_bits))
            .map_err(spi_errno)?;
        if state.max_speed_hz != 0 {
            self.bus.set_freq(state.max_speed_hz).map_err(spi_errno)?;
        }
        self.bus.transfer_full_duplex(tx, rx).map_err(spi_errno)
    }

    fn set_mode_bits(&self, bits: u32) -> Result<(), i32> {
        validate_mode(bits).map_err(|_| EINVAL)?;
        // Only CPOL/CPHA are expressible through SpiBus; refuse
        // the rest honestly instead of silently ignoring them.
        if bits & !(mode::CPHA | mode::CPOL) != 0 {
            return Err(EOPNOTSUPP);
        }
        self.state.lock().mode_bits = bits;
        Ok(())
    }

    fn ioctl_inner(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, i32> {
        let read_u8 = |ctx: &dyn IoctlContext| -> Result<u8, i32> {
            let mut b = [0u8; 1];
            ctx.read(arg, &mut b).map_err(|_| EFAULT)?;
            Ok(b[0])
        };
        let read_u32 = |ctx: &dyn IoctlContext| -> Result<u32, i32> {
            let mut b = [0u8; 4];
            ctx.read(arg, &mut b).map_err(|_| EFAULT)?;
            Ok(u32::from_le_bytes(b))
        };
        let write_u8 = |ctx: &dyn IoctlContext, v: u8| -> Result<u64, i32> {
            ctx.write(arg, &[v]).map_err(|_| EFAULT)?;
            Ok(0)
        };
        let write_u32 = |ctx: &dyn IoctlContext, v: u32| -> Result<u64, i32> {
            ctx.write(arg, &v.to_le_bytes()).map_err(|_| EFAULT)?;
            Ok(0)
        };
        // The state as it is now, by value: the copies to the caller can
        // fault and wait, and must not run with its lock held.
        let mode_bits = self.state.lock().mode_bits;
        match cmd {
            SPI_IOC_RD_MODE => write_u8(ctx, mode_bits as u8),
            SPI_IOC_WR_MODE => {
                let v = read_u8(ctx)?;
                self.set_mode_bits(u32::from(v))?;
                Ok(0)
            }
            SPI_IOC_RD_MODE32 => write_u32(ctx, mode_bits),
            SPI_IOC_WR_MODE32 => {
                let v = read_u32(ctx)?;
                self.set_mode_bits(v)?;
                Ok(0)
            }
            SPI_IOC_RD_LSB_FIRST => write_u8(ctx, u8::from(mode_bits & mode::LSB_FIRST != 0)),
            SPI_IOC_WR_LSB_FIRST => {
                // No SpiBus knob for bit order; refuse a set,
                // accept clearing what was never set.
                if read_u8(ctx)? != 0 {
                    Err(EOPNOTSUPP)
                } else {
                    Ok(0)
                }
            }
            SPI_IOC_RD_BITS_PER_WORD => {
                let bits = self.state.lock().bits_per_word;
                write_u8(ctx, bits)
            }
            SPI_IOC_WR_BITS_PER_WORD => {
                let v = read_u8(ctx)?;
                if v != 0 && !(4..=32).contains(&v) {
                    return Err(EINVAL);
                }
                // Only 8-bit words are clocked by SpiBus transfers.
                if v != 0 && v != 8 {
                    return Err(EOPNOTSUPP);
                }
                self.state.lock().bits_per_word = if v == 0 { 8 } else { v };
                Ok(0)
            }
            SPI_IOC_RD_MAX_SPEED_HZ => {
                let speed = self.state.lock().max_speed_hz;
                write_u32(ctx, speed)
            }
            SPI_IOC_WR_MAX_SPEED_HZ => {
                self.state.lock().max_speed_hz = read_u32(ctx)?;
                Ok(0)
            }
            _ => {
                let Some(n) = spi_ioc_message_len(cmd) else {
                    return Err(EOPNOTSUPP);
                };
                self.message(n, arg, ctx)
            }
        }
    }

    /// `SPI_IOC_MESSAGE(N)`: N transfers, total bytes returned.
    fn message(&self, n: usize, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, i32> {
        let mut buf = alloc::vec![0u8; n * SPI_IOC_TRANSFER_SIZE];
        ctx.read(arg, &mut buf).map_err(|_| EFAULT)?;
        let mut total: u64 = 0;
        for i in 0..n {
            let t = spidev::decode_transfer(&buf, i).map_err(|_| EINVAL)?;
            let len = t.len as usize;
            if len > MAX_TRANSFER {
                return Err(EINVAL);
            }
            if t.bits_per_word != 0 && t.bits_per_word != 8 {
                return Err(EOPNOTSUPP);
            }
            if t.tx_nbits > 1 || t.rx_nbits > 1 {
                return Err(EOPNOTSUPP);
            }
            let mut tx = alloc::vec![0u8; len];
            if t.tx_buf != 0 && len != 0 {
                ctx.read(t.tx_buf, &mut tx).map_err(|_| EFAULT)?;
            }
            let mut rx = alloc::vec![0u8; len];
            if t.speed_hz != 0 {
                let saved = self.state.lock().max_speed_hz;
                self.state.lock().max_speed_hz = t.speed_hz;
                let result = self.transfer(&mut tx, &mut rx);
                self.state.lock().max_speed_hz = saved;
                result?;
            } else {
                self.transfer(&mut tx, &mut rx)?;
            }
            if t.rx_buf != 0 && len != 0 {
                ctx.write(t.rx_buf, &rx).map_err(|_| EFAULT)?;
            }
            total += u64::from(t.len);
        }
        Ok(total)
    }
}

impl FileOps for SpidevFile {
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            Box::pin(async move {
                let len = buf.len().min(MAX_TRANSFER);
                let mut tx = alloc::vec![0u8; len];
                let mut rx = alloc::vec![0u8; len];
                self.transfer(&mut tx, &mut rx)
                    .map_err(|_| FsError::Io(narf_block::BlockError::IOError))?;
                buf[..len].copy_from_slice(&rx);
                Ok(len)
            })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            Box::pin(async move {
                let len = buf.len().min(MAX_TRANSFER);
                let mut tx = buf[..len].to_vec();
                let mut rx = alloc::vec![0u8; len];
                self.transfer(&mut tx, &mut rx)
                    .map_err(|_| FsError::Io(narf_block::BlockError::IOError))?;
                Ok(len)
            })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            Ok(match self.ioctl_inner(cmd, arg, ctx) {
                Ok(v) => v,
                Err(errno) => (-i64::from(errno)) as u64,
            })
        })
    }
    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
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
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        narf_filesystem::devfs::linux_makedev(SPIDEV_MAJOR, self.nr as u32)
    }
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        narf_filesystem::devfs::char_device_inode(self.rdev())
    }
    fn is_stream(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_spidev_name_parse() -> TestResult {
        if parse_name("spidev0.0") != Some(0)
            || parse_name("spidev3.0") != Some(3)
            || parse_name("spidev0.1").is_some()
            || parse_name("spidev00.0").is_some()
            || parse_name("spidev.0").is_some()
            || parse_name("spidev0").is_some()
            || SPIDEV_MAJOR != 153
        {
            return TestResult::Fail("spidev name parse wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-spi", smoke_spidev_name_parse);
}
