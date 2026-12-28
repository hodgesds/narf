// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! gpiochip devfs wiring: `/dev/gpiochip<N>` per registered
//! controller (tracker #3755). The codec in [`crate::chardev`]
//! decoded the v2 UAPI; this is the node behind it.
//!
//! Chip number `N` is the controller's index in the registry
//! snapshot. Linux allocates the gpiochip major dynamically
//! (conventionally 254); NARF's RTC node holds 254:0, so chips
//! take 254:16+N to keep rdevs unique without inventing a major.
//!
//! Supported: `GPIO_GET_CHIPINFO_IOCTL`, `GPIO_V2_GET_LINEINFO_IOCTL`,
//! `GPIO_V2_GET_LINE_IOCTL` (line fd installed via
//! `IoctlContext::install_file`, fd written back into the request),
//! and on the line fd `GPIO_V2_LINE_GET_VALUES_IOCTL`,
//! `GPIO_V2_LINE_SET_VALUES_IOCTL`, `GPIO_V2_LINE_SET_CONFIG_IOCTL`.
//! Direction goes through `GpioController::set_direction`;
//! ACTIVE_LOW is honoured in values. What the controller trait
//! cannot express refuses `-EOPNOTSUPP` rather than being silently
//! ignored: edge events (no event queue yet), bias, open-drain /
//! open-source, debounce and per-line flag attrs.
//!
//! Capability gate (NARF policy, as i2c-dev/spidev): opening
//! requires `CAP_SYS_RAWIO`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};
use narf_lib::sync::IrqSafeSpinLock;

use crate::chardev::{
    self, attr_id, line_flags, GPIOCHIP_INFO_SIZE, GPIO_GET_CHIPINFO_IOCTL,
    GPIO_V2_GET_LINEINFO_IOCTL, GPIO_V2_GET_LINE_IOCTL, GPIO_V2_LINES_MAX,
    GPIO_V2_LINE_CONFIG_SIZE, GPIO_V2_LINE_GET_VALUES_IOCTL, GPIO_V2_LINE_INFO_SIZE,
    GPIO_V2_LINE_REQUEST_SIZE, GPIO_V2_LINE_SET_CONFIG_IOCTL, GPIO_V2_LINE_SET_VALUES_IOCTL,
    GPIO_V2_LINE_VALUES_SIZE,
};
use crate::{GpioController, GpioDirection, GpioError};

/// Linux dynamic gpiochip major (conventional allocation).
pub const GPIOCHIP_MAJOR: u32 = 254;
/// First gpiochip minor; 254:0 is the RTC node.
pub const GPIOCHIP_MINOR_BASE: u32 = 16;
/// `CAP_SYS_RAWIO` (include/uapi/linux/capability.h).
const CAP_SYS_RAWIO: u32 = 17;

const EINVAL: i32 = 22;
const EFAULT: i32 = 14;
const EIO: i32 = 5;
const EMFILE: i32 = 24;
const EOPNOTSUPP: i32 = 95;

/// Install the devfs provider. Idempotent; lookup/enumeration read
/// the live registry, so chips appear as controllers register.
pub fn init() {
    narf_filesystem::devfs::register_provider(narf_filesystem::devfs::DeviceProvider {
        name: "gpiochip",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}

fn parse_name(name: &str) -> Option<usize> {
    let nr: usize = name.strip_prefix("gpiochip")?.parse().ok()?;
    if format!("gpiochip{nr}") != name {
        return None;
    }
    Some(nr)
}

fn lookup(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let nr = parse_name(name)?;
    let chip = crate::registry::list().into_iter().nth(nr)?;
    Some(TcbArc::new(GpiochipNode { chip, nr }))
}

fn enumerate() -> Vec<(String, FileType)> {
    (0..crate::registry::list().len())
        .map(|nr| (format!("gpiochip{nr}"), FileType::Special))
        .collect()
}

fn rdev_of(nr: usize) -> u64 {
    narf_filesystem::devfs::linux_makedev(GPIOCHIP_MAJOR, GPIOCHIP_MINOR_BASE + nr as u32)
}

fn chip_stat() -> Stat {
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

#[derive(Debug)]
struct GpiochipNode {
    chip: Arc<dyn GpioController>,
    nr: usize,
}

impl FileOps for GpiochipNode {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }
    fn stat(&self) -> Stat {
        chip_stat()
    }
    fn rdev(&self) -> u64 {
        rdev_of(self.nr)
    }
    fn ino(&self) -> u64 {
        narf_filesystem::devfs::char_device_inode(rdev_of(self.nr))
    }
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        if !narf_filesystem::caller_capable(CAP_SYS_RAWIO) {
            return Err(FsError::OperationNotPermitted);
        }
        Ok(Some(TcbArc::new(GpiochipFile {
            chip: self.chip.clone(),
            nr: self.nr,
        })))
    }
}

#[derive(Debug)]
struct GpiochipFile {
    chip: Arc<dyn GpioController>,
    nr: usize,
}

fn gpio_errno(e: GpioError) -> i32 {
    match e {
        GpioError::InvalidPin | GpioError::WrongDirection => EINVAL,
        GpioError::Unsupported => EOPNOTSUPP,
        _ => EIO,
    }
}

/// Flags this wiring cannot honour through `GpioController`.
fn unsupported_flags(flags: u64) -> bool {
    flags
        & (line_flags::EDGE_RISING
            | line_flags::EDGE_FALLING
            | line_flags::OPEN_DRAIN
            | line_flags::OPEN_SOURCE
            | line_flags::BIAS_PULL_UP
            | line_flags::BIAS_PULL_DOWN
            | line_flags::BIAS_DISABLED
            | line_flags::EVENT_CLOCK_REALTIME
            | line_flags::EVENT_CLOCK_HTE)
        != 0
}

/// `OUTPUT_VALUES` attr value from a config at `config_off`, if
/// present. `Err` on attrs this wiring cannot honour (per-line
/// FLAGS, DEBOUNCE).
fn output_values_attr(buf: &[u8], config_off: usize) -> Result<Option<u64>, i32> {
    let num_attrs = u32::from_le_bytes([
        buf[config_off + 8],
        buf[config_off + 9],
        buf[config_off + 10],
        buf[config_off + 11],
    ]) as usize;
    let mut out = None;
    for i in 0..num_attrs {
        let off = config_off + 16 + i * chardev::GPIO_V2_LINE_ATTR_SIZE;
        let id = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        if id == attr_id::OUTPUT_VALUES {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[off + 8..off + 16]);
            out = Some(u64::from_le_bytes(b));
        } else {
            return Err(EOPNOTSUPP);
        }
    }
    Ok(out)
}

impl GpiochipFile {
    fn apply_config(
        &self,
        offsets: &[u32],
        flags: u64,
        output_values: Option<u64>,
    ) -> Result<(), i32> {
        if unsupported_flags(flags) {
            return Err(EOPNOTSUPP);
        }
        let direction = if flags & line_flags::OUTPUT != 0 {
            GpioDirection::Output
        } else {
            GpioDirection::Input
        };
        for (i, &off) in offsets.iter().enumerate() {
            self.chip
                .set_direction(off as u16, direction)
                .map_err(gpio_errno)?;
            if direction == GpioDirection::Output {
                let logical = output_values.is_some_and(|v| v >> i & 1 != 0);
                let physical = logical ^ (flags & line_flags::ACTIVE_LOW != 0);
                self.chip
                    .set_pin(off as u16, physical)
                    .map_err(gpio_errno)?;
            }
        }
        Ok(())
    }

    fn ioctl_inner(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, i32> {
        match cmd {
            GPIO_GET_CHIPINFO_IOCTL => {
                let mut out = [0u8; GPIOCHIP_INFO_SIZE];
                chardev::encode_chip_info(
                    &format!("gpiochip{}", self.nr),
                    self.chip.name(),
                    u32::from(self.chip.pin_count()),
                    &mut out,
                )
                .map_err(|_| EINVAL)?;
                ctx.write(arg, &out).map_err(|_| EFAULT)?;
                Ok(0)
            }
            GPIO_V2_GET_LINEINFO_IOCTL => {
                let mut buf = alloc::vec![0u8; GPIO_V2_LINE_INFO_SIZE];
                ctx.read(arg, &mut buf).map_err(|_| EFAULT)?;
                // offset at 64, num_attrs at 68, flags at 72.
                let offset = u32::from_le_bytes([buf[64], buf[65], buf[66], buf[67]]);
                if offset >= u32::from(self.chip.pin_count()) {
                    return Err(EINVAL);
                }
                buf.iter_mut().for_each(|b| *b = 0);
                buf[64..68].copy_from_slice(&offset.to_le_bytes());
                ctx.write(arg, &buf).map_err(|_| EFAULT)?;
                Ok(0)
            }
            GPIO_V2_GET_LINE_IOCTL => {
                let mut buf = alloc::vec![0u8; GPIO_V2_LINE_REQUEST_SIZE];
                ctx.read(arg, &mut buf).map_err(|_| EFAULT)?;
                let req = chardev::decode_line_request(&buf, u32::from(self.chip.pin_count()))
                    .map_err(|_| EINVAL)?;
                let offsets: Vec<u32> = (0..req.num_lines as usize)
                    .map(|i| chardev::request_offset(&buf, i))
                    .collect();
                let config_off = GPIO_V2_LINES_MAX * 4 + 32;
                let output_values = output_values_attr(&buf, config_off)?;
                self.apply_config(&offsets, req.flags, output_values)?;
                // Shared header: installed into the caller's fd table.
                let line: TcbArc<dyn FileOps> =
                    narf_filesystem::ioctl_domain::shared_file(GpioLineFile {
                        chip: self.chip.clone(),
                        nr: self.nr,
                        offsets,
                        flags: IrqSafeSpinLock::new(req.flags),
                    });
                let fd = ctx.install_file(line, true).map_err(|e| match e {
                    FsError::TooManyOpenFiles => EMFILE,
                    _ => EIO,
                })?;
                // fd field follows num_lines + event_buffer_size.
                let fd_off = config_off + GPIO_V2_LINE_CONFIG_SIZE + 8;
                ctx.write(arg + fd_off as u64, &fd.to_le_bytes())
                    .map_err(|_| EFAULT)?;
                Ok(0)
            }
            _ => Err(EOPNOTSUPP),
        }
    }
}

impl FileOps for GpiochipFile {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async { Err(FsError::BadFd) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async { Err(FsError::BadFd) }) };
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
        chip_stat()
    }
    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        rdev_of(self.nr)
    }
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        narf_filesystem::devfs::char_device_inode(rdev_of(self.nr))
    }
}

/// One requested line set (`gpio_v2_line_request` fd).
#[derive(Debug)]
struct GpioLineFile {
    chip: Arc<dyn GpioController>,
    nr: usize,
    offsets: Vec<u32>,
    flags: IrqSafeSpinLock<u64>,
}

impl GpioLineFile {
    fn ioctl_inner(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, i32> {
        match cmd {
            GPIO_V2_LINE_GET_VALUES_IOCTL => {
                let mut buf = [0u8; GPIO_V2_LINE_VALUES_SIZE];
                ctx.read(arg, &mut buf).map_err(|_| EFAULT)?;
                let (_bits, mask) = chardev::decode_line_values(&buf).map_err(|_| EINVAL)?;
                let active_low = *self.flags.lock() & line_flags::ACTIVE_LOW != 0;
                let mut bits = 0u64;
                for (i, &off) in self.offsets.iter().enumerate() {
                    if mask >> i & 1 == 0 {
                        continue;
                    }
                    let physical = self.chip.read_pin(off as u16).map_err(gpio_errno)?;
                    if physical ^ active_low {
                        bits |= 1 << i;
                    }
                }
                let mut out = [0u8; GPIO_V2_LINE_VALUES_SIZE];
                chardev::encode_line_values(bits, mask, &mut out).map_err(|_| EINVAL)?;
                ctx.write(arg, &out).map_err(|_| EFAULT)?;
                Ok(0)
            }
            GPIO_V2_LINE_SET_VALUES_IOCTL => {
                let flags = *self.flags.lock();
                if flags & line_flags::OUTPUT == 0 {
                    return Err(EINVAL);
                }
                let mut buf = [0u8; GPIO_V2_LINE_VALUES_SIZE];
                ctx.read(arg, &mut buf).map_err(|_| EFAULT)?;
                let (bits, mask) = chardev::decode_line_values(&buf).map_err(|_| EINVAL)?;
                let active_low = flags & line_flags::ACTIVE_LOW != 0;
                for (i, &off) in self.offsets.iter().enumerate() {
                    if mask >> i & 1 == 0 {
                        continue;
                    }
                    let physical = (bits >> i & 1 != 0) ^ active_low;
                    self.chip
                        .set_pin(off as u16, physical)
                        .map_err(gpio_errno)?;
                }
                Ok(0)
            }
            GPIO_V2_LINE_SET_CONFIG_IOCTL => {
                let mut buf = alloc::vec![0u8; GPIO_V2_LINE_CONFIG_SIZE];
                ctx.read(arg, &mut buf).map_err(|_| EFAULT)?;
                let mut b = [0u8; 8];
                b.copy_from_slice(&buf[..8]);
                let flags = u64::from_le_bytes(b);
                chardev::validate_line_flags(flags).map_err(|_| EINVAL)?;
                if unsupported_flags(flags) {
                    return Err(EOPNOTSUPP);
                }
                let output_values = output_values_attr(&buf, 0)?;
                let chip_file = GpiochipFile {
                    chip: self.chip.clone(),
                    nr: self.nr,
                };
                chip_file.apply_config(&self.offsets, flags, output_values)?;
                *self.flags.lock() = flags;
                Ok(0)
            }
            _ => Err(EOPNOTSUPP),
        }
    }
}

impl FileOps for GpioLineFile {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            // Edge events are refused at request time; nothing to read.
            Box::pin(async { Err(FsError::BadFd) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async { Err(FsError::BadFd) }) };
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
        chip_stat()
    }
    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        rdev_of(self.nr)
    }
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        narf_filesystem::devfs::char_device_inode(rdev_of(self.nr))
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_gpiochip_name_parse() -> TestResult {
        if parse_name("gpiochip0") != Some(0)
            || parse_name("gpiochip12") != Some(12)
            || parse_name("gpiochip00").is_some()
            || parse_name("gpiochip").is_some()
            || parse_name("gpiochip0x").is_some()
            || GPIOCHIP_MAJOR != 254
            || GPIOCHIP_MINOR_BASE == 0
        {
            return TestResult::Fail("gpiochip name parse wrong");
        }
        // Edge/bias flags refuse; plain input/output/active-low pass.
        if !unsupported_flags(line_flags::INPUT | line_flags::EDGE_RISING)
            || !unsupported_flags(line_flags::OUTPUT | line_flags::BIAS_PULL_UP)
            || unsupported_flags(line_flags::OUTPUT | line_flags::ACTIVE_LOW)
            || unsupported_flags(line_flags::INPUT)
        {
            return TestResult::Fail("gpiochip unsupported-flag gate wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-gpio", smoke_gpiochip_name_parse);
}
