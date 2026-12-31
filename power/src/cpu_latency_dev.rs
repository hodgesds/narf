// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/cpu_dma_latency` and `/dev/cpu_wakeup_latency`: how a program limits
//! the exit latency of the CPUs' idle states, after Linux v7.4
//! `kernel/power/qos.c` (`cpu_latency_qos_fops`, `cpu_wakeup_latency_qos_fops`).
//!
//! An open file is one request, which ends when the file is closed. A write sets
//! its limit in microseconds: four bytes are the number itself, anything else is
//! hexadecimal text. A read gives the limit that holds now, the smallest one of
//! all requests, as four bytes.
//!
//! - `cpu_dma_latency` holds in a running system.
//! - `cpu_wakeup_latency` holds in suspend-to-idle as well ([`crate::s2idle`]).

use alloc::boxed::Box;
use alloc::string::String;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::devfs::{char_device_inode, linux_makedev};
use narf_filesystem::{FileOps, FileType, FsError, FsFuture, Mode, Stat};
use narf_power_core::qos::{LatencyConstraints, LatencyRequest, CPU_LATENCY, CPU_WAKEUP_LATENCY};

/// `MISC_MAJOR`.
const MISC_MAJOR: u32 = 10;
/// `PM_QOS_DEFAULT_VALUE`: no wish of one's own.
const PM_QOS_DEFAULT_VALUE: i32 = -1;

/// One of the two devices. `misc_register` numbers those with
/// `MISC_DYNAMIC_MINOR` from 256 on, in the order in which they come.
#[derive(Debug)]
struct Device {
    name: &'static str,
    minor: u32,
    constraints: &'static LatencyConstraints,
    /// `cpu_latency_qos_apply`: a new limit is for the CPUs that are idle, too.
    /// The one for a wakeup is read when a CPU enters suspend-to-idle.
    wakes_idle_cpus: bool,
    /// The value of [`PM_QOS_DEFAULT_VALUE`], for the device that takes it.
    default_us: Option<i32>,
}

static DEVICES: [Device; 2] = [
    Device {
        name: "cpu_dma_latency",
        minor: 256,
        constraints: &CPU_LATENCY,
        wakes_idle_cpus: true,
        default_us: Some(narf_power_core::qos::CPU_LATENCY_DEFAULT_US),
    },
    Device {
        name: "cpu_wakeup_latency",
        minor: 257,
        constraints: &CPU_WAKEUP_LATENCY,
        wakes_idle_cpus: false,
        default_us: None,
    },
];

impl Device {
    fn rdev(&self) -> u64 {
        linux_makedev(MISC_MAJOR, self.minor)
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

    fn changed(&self, changed: bool) {
        if changed && self.wakes_idle_cpus {
            narf_scheduler::wake_up_all_idle_cpus();
        }
    }
}

/// `kstrtos32_from_user(buf, count, 16, &value)`.
fn parse_hex(buf: &[u8]) -> Result<i32, FsError> {
    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let digits = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .unwrap_or(digits);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(FsError::InvalidData);
    }
    let value = i64::from_str_radix(digits, 16).map_err(|_| FsError::OutOfRange)?;
    i32::try_from(if negative { -value } else { value }).map_err(|_| FsError::OutOfRange)
}

/// One open of a device (`struct pm_qos_request`).
#[derive(Debug)]
struct RequestFile {
    device: &'static Device,
    request: LatencyRequest,
}

impl RequestFile {
    fn new(device: &'static Device) -> Self {
        Self {
            device,
            request: device.constraints.add(),
        }
    }

    fn set(&self, buf: &[u8]) -> Result<usize, FsError> {
        let value = match <[u8; 4]>::try_from(buf) {
            Ok(bytes) => i32::from_ne_bytes(bytes),
            Err(_) => parse_hex(buf)?,
        };
        let value = match self.device.default_us {
            Some(default) if value == PM_QOS_DEFAULT_VALUE => default,
            // `cpu_latency_qos_update_request` leaves a request alone that it is
            // given no valid value for, and the write succeeds.
            Some(_) if value < 0 => return Ok(buf.len()),
            None if value < 0 => return Err(FsError::InvalidData),
            _ => value,
        };
        self.device.changed(self.request.update(value));
        Ok(buf.len())
    }
}

impl Drop for RequestFile {
    fn drop(&mut self) {
        self.device.changed(self.request.remove());
    }
}

impl FileOps for RequestFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            // `simple_read_from_buffer`.
            let value = self.device.constraints.limit_us().to_ne_bytes();
            let start = usize::try_from(offset).map_or(value.len(), |o| o.min(value.len()));
            let len = buf.len().min(value.len() - start);
            buf[..len].copy_from_slice(&value[start..start + len]);
            Ok(len)
        })
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.set(buf) })
    }

    fn stat(&self) -> Stat {
        self.device.stat()
    }

    fn rdev(&self) -> u64 {
        self.device.rdev()
    }

    fn ino(&self) -> u64 {
        char_device_inode(self.device.rdev())
    }
}

/// The inode in `/dev`; each `open(2)` gets a request of its own.
#[derive(Debug)]
struct Node(&'static Device);

impl FileOps for Node {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }

    fn stat(&self) -> Stat {
        self.0.stat()
    }

    fn rdev(&self) -> u64 {
        self.0.rdev()
    }

    fn ino(&self) -> u64 {
        char_device_inode(self.0.rdev())
    }

    fn open_instance(&self) -> Option<TcbArc<dyn FileOps>> {
        Some(TcbArc::new(RequestFile::new(self.0)))
    }
}

fn node(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let device = DEVICES.iter().find(|device| device.name == name)?;
    Some(TcbArc::new(Node(device)))
}

/// `cpu_latency_qos_init`: the nodes in `/dev` and their class devices.
pub(crate) fn install() {
    use narf_filesystem::sysfs::{
        class_glue::class_device_virtual, kobject_add_attr, kobject_add_uevent_attr,
        kobject_emit_uevent, register_char_dev_link,
    };
    narf_filesystem::devfs::register_provider(narf_filesystem::devfs::DeviceProvider {
        name: "cpu-latency-qos",
        lookup: node,
        lookup_dir: |_| None,
        enumerate: || {
            let names = DEVICES.iter().map(|device| String::from(device.name));
            names.map(|name| (name, FileType::Special)).collect()
        },
    });
    for device in &DEVICES {
        let Some(kobj) = class_device_virtual("misc", device.name) else {
            continue;
        };
        kobject_add_attr(&kobj, "dev", move || {
            alloc::format!("{MISC_MAJOR}:{}\n", device.minor)
        });
        kobject_add_uevent_attr(
            &kobj,
            alloc::format!(
                "MAJOR={MISC_MAJOR}\nMINOR={}\nDEVNAME={}\n",
                device.minor,
                device.name
            ),
        );
        register_char_dev_link(MISC_MAJOR, device.minor, "misc", device.name);
        kobject_emit_uevent(&kobj, narf_filesystem::uevent::UeventAction::Add);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The limit follows what is written to an open file, and ends with it.
    fn smoke_open_file_is_a_latency_request() -> TestResult {
        for device in &DEVICES {
            let constraints = device.constraints;
            let free = constraints.limit_us();
            if free <= 400 {
                return TestResult::Skip("a program of the booted system limits the latency");
            }
            let Some(file) = node(device.name).and_then(|node| node.open_instance()) else {
                return TestResult::Fail("the device does not open");
            };
            let write = |data: &[u8]| narf_scheduler::block_on_spin(file.write(0, data));
            if constraints.limit_us() != free {
                return TestResult::Fail("an open file limits something before a write");
            }
            if write(&400i32.to_ne_bytes()) != Ok(4) || constraints.limit_us() != 400 {
                return TestResult::Fail("four bytes did not set the limit");
            }
            // Text of another length is hexadecimal.
            if write(b"0x12C\n") != Ok(6) || constraints.limit_us() != 300 {
                return TestResult::Fail("text did not set the limit");
            }
            let mut value = [0; 8];
            if narf_scheduler::block_on_spin(file.read(0, &mut value)) != Ok(4)
                || value[..4] != 300i32.to_ne_bytes()
            {
                return TestResult::Fail("a read did not give the limit");
            }
            if write(b"12z45") != Err(FsError::InvalidData)
                || write(b"100000000") != Err(FsError::OutOfRange)
                || constraints.limit_us() != 300
            {
                return TestResult::Fail("a bad write changed the limit");
            }
            // Only the wakeup device refuses a negative number.
            let negative = write(&(-2i32).to_ne_bytes());
            if negative.is_err() != device.default_us.is_none() || constraints.limit_us() != 300 {
                return TestResult::Fail("a negative number was taken for a limit");
            }
            drop(file);
            if constraints.limit_us() != free {
                return TestResult::Fail("the limit stayed after the close");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("power/idle", smoke_open_file_is_a_latency_request);
}
