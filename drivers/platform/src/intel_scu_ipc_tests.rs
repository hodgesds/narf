// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the SCU / PMC IPC against a fake mailbox: the command word
//! and buffer layout of `intel_scu_ipc_dev_command_with_size` /
//! `_simple_command`, the outcome codes of `intel_scu_ipc_get` and
//! `busy_loop`, the single-device rule and the `intel_scu_ipc` class
//! device, and the `_CRS` resource picks of `intel_scu_platform_probe`.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::task::{Context, Waker};

use narf_aml::resource::ResourceItem;
use narf_filesystem::sysfs::{class_register, get_or_create_child, get_root, Kobject};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::errno::{EBUSY, EINVAL, EIO, ETIMEDOUT};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use narf_lib::tcb_arena::TcbArc;

/// What the fake mailbox does with the next commands.
#[derive(Debug, Default)]
pub(crate) struct FakeIpcState {
    wbuf: [u32; 4],
    written: usize,
    rbuf: [u32; 4],
    /// A command is running: set when the command register is written,
    /// cleared by the status read that finds it done (busy clear), as the
    /// mailbox goes idle when its command ends.
    in_command: bool,
    busy_left: u32,
    /// Every command: the command register value and the write-buffer
    /// bytes written for it.
    pub commands: Vec<(u32, Vec<u8>)>,
    /// Read-buffer contents for the next commands (zeros once empty).
    pub responses: VecDeque<[u8; 4]>,
    /// Status reads that report busy after each command.
    pub busy_polls: u32,
    /// The error bit after each command.
    pub error: bool,
    /// The running command stays busy while set: it never ends on its own.
    /// A command that already ended is not affected.
    pub stuck: bool,
    /// Busy before any command (another agent's command in flight).
    pub busy_before: bool,
}

#[derive(Debug)]
pub(crate) struct FakeIpc(pub IrqSafeSpinLock<FakeIpcState>);

impl FakeIpc {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(IrqSafeSpinLock::new(FakeIpcState::default())))
    }

    /// The commands so far, emptied.
    pub(crate) fn take(&self) -> Vec<(u32, Vec<u8>)> {
        core::mem::take(&mut self.0.lock().commands)
    }

    /// The PMC messages so far: each command's write-buffer bytes cut to
    /// the size field, after checking the command is `PMC_USBC_CMD` with
    /// `IPC_IOC`.
    pub(crate) fn take_pmc(&self) -> Option<Vec<Vec<u8>>> {
        self.take()
            .into_iter()
            .map(|(cmd, mut bytes)| {
                if cmd & 0xffff != 0x01a7 {
                    return None;
                }
                bytes.truncate((cmd >> 16) as usize);
                Some(bytes)
            })
            .collect()
    }
}

impl ScuIpcIo for FakeIpc {
    fn read32(&self, offset: u32) -> u32 {
        let mut s = self.0.lock();
        match offset {
            IPC_STATUS => {
                if s.busy_before || (s.in_command && s.stuck) {
                    return IPC_STATUS_BUSY;
                }
                if !s.in_command {
                    return 0;
                }
                if s.busy_left > 0 {
                    s.busy_left -= 1;
                    return IPC_STATUS_BUSY;
                }
                s.in_command = false;
                if s.error {
                    IPC_STATUS_ERR
                } else {
                    0
                }
            }
            o if (IPC_READ_BUFFER..IPC_READ_BUFFER + 16).contains(&o) => {
                s.rbuf[((o - IPC_READ_BUFFER) / 4) as usize]
            }
            _ => 0,
        }
    }

    fn write32(&self, offset: u32, value: u32) {
        let mut s = self.0.lock();
        match offset {
            0 => {
                let n = s.written;
                let bytes: Vec<u8> = s.wbuf[..n].iter().flat_map(|w| w.to_le_bytes()).collect();
                s.commands.push((value, bytes));
                s.written = 0;
                s.wbuf = [0; 4];
                let r = s.responses.pop_front().unwrap_or([0; 4]);
                s.rbuf = [u32::from_le_bytes(r), 0, 0, 0];
                s.in_command = true;
                s.busy_left = s.busy_polls;
            }
            o if (IPC_WRITE_BUFFER..IPC_WRITE_BUFFER + 16).contains(&o) => {
                let i = ((o - IPC_WRITE_BUFFER) / 4) as usize;
                s.wbuf[i] = value;
                s.written = s.written.max(i + 1);
            }
            _ => {}
        }
    }
}

/// Register a fake mailbox as the IPC device.
pub(crate) fn register_fake(
    parent: Option<&TcbArc<Kobject>>,
) -> Result<(Arc<FakeIpc>, Arc<IntelScuIpcDev>), &'static str> {
    let fake = FakeIpc::new();
    let dev = intel_scu_ipc_register(
        parent,
        IntelScuIpcData {
            io: fake.clone(),
            irq: None,
        },
    )
    .map_err(|_| "IPC registration failed")?;
    Ok((fake, dev))
}

/// Run an IPC future to completion from the test harness, which runs
/// outside any task: its timer sleeps are driven by the bridge's pump.
pub(crate) fn wait<F: core::future::Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

fn reset() {
    __reset_for_test();
    narf_filesystem::sysfs::__reset_for_test();
}

fn finish(r: Result<(), &'static str>) -> TestResult {
    reset();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// The command register gets `(size << 16) | (sub << 12) | cmd | IPC_IOC`;
/// input dwords go to the write buffer from 0x80, output bytes come from
/// the read buffer at 0x90; a simple command writes no data.
fn smoke_scu_ipc_command_layout() -> TestResult {
    reset();
    let r = (|| {
        let (fake, dev) = register_fake(None)?;
        fake.0.lock().responses.push_back([0xaa, 0xbb, 0xcc, 0xdd]);
        let mut out = [0u8; 3];
        wait(dev.command_with_size(0xa7, 3, &[1, 2, 3, 4, 5, 6], 6, &mut out))
            .map_err(|_| "command failed")?;
        let sent = fake.take();
        if sent
            != vec![(
                (6 << 16) | (3 << 12) | 0xa7 | IPC_IOC,
                vec![1, 2, 3, 4, 5, 6, 0, 0],
            )]
        {
            return Err("command word or write buffer wrong");
        }
        if out != [0xaa, 0xbb, 0xcc] {
            return Err("read buffer not returned");
        }
        // `size` is the caller's, `command` passes the input length.
        wait(dev.command_with_size(0x10, 0, &[9], 4, &mut [])).map_err(|_| "command failed")?;
        wait(dev.command(0x11, 1, &[7, 7, 7, 7, 7], &mut [])).map_err(|_| "command failed")?;
        wait(dev.simple_command(0x5, 2)).map_err(|_| "simple command failed")?;
        let words: Vec<(u32, usize)> = fake.take().iter().map(|(c, b)| (*c, b.len())).collect();
        if words
            != vec![
                ((4 << 16) | 0x10 | IPC_IOC, 4),
                ((5 << 16) | (1 << 12) | 0x11 | IPC_IOC, 8),
                ((2 << 12) | 0x5 | IPC_IOC, 0),
            ]
        {
            return Err("size / sub-command / simple command layout wrong");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!(
    "drivers/platform/intel_scu_ipc",
    smoke_scu_ipc_command_layout
);

/// Over 16 bytes either way is `-EINVAL` before the mailbox is touched; a
/// mailbox busy at the start is `-EBUSY` with nothing written; busy that
/// clears is success (after timer sleeps between status reads); the error
/// bit is `-EIO`; busy past the timeout is `-ETIMEDOUT`, reached by
/// sleeping, and leaves the read buffer unread.
fn smoke_scu_ipc_outcomes() -> TestResult {
    reset();
    let r = (|| {
        let (fake, dev) = register_fake(None)?;
        if wait(dev.command(0xa7, 0, &[0; 17], &mut [])) != Err(EINVAL)
            || wait(dev.command(0xa7, 0, &[0; 4], &mut [0; 17])) != Err(EINVAL)
            || !fake.take().is_empty()
        {
            return Err("oversized buffers not -EINVAL before the mailbox");
        }
        fake.0.lock().busy_before = true;
        if wait(dev.command(0xa7, 0, &[1], &mut [])) != Err(EBUSY)
            || wait(dev.simple_command(1, 0)) != Err(EBUSY)
            || !fake.take().is_empty()
        {
            return Err("a busy mailbox not -EBUSY");
        }
        fake.0.lock().busy_before = false;
        fake.0.lock().busy_polls = 5;
        if wait(dev.simple_command(1, 0)).is_err() {
            return Err("busy that clears must succeed");
        }
        fake.0.lock().busy_polls = 0;
        fake.0.lock().error = true;
        if wait(dev.command(0xa7, 0, &[1], &mut [0; 4])) != Err(EIO) {
            return Err("error bit not -EIO");
        }
        fake.0.lock().error = false;
        // One command at a time, waited for by sleeping: while the first
        // sleeps in its status wait the second is parked on the mutex and
        // has not touched the mailbox.
        fake.take();
        fake.0.lock().stuck = true;
        {
            let mut first = core::pin::pin!(dev.simple_command(1, 0));
            let mut second = core::pin::pin!(dev.simple_command(2, 0));
            let mut cx = Context::from_waker(Waker::noop());
            if first.as_mut().poll(&mut cx).is_ready()
                || second.as_mut().poll(&mut cx).is_ready()
                || fake.take().len() != 1
            {
                return Err("a second command did not wait for the first");
            }
            fake.0.lock().stuck = false;
            if wait(first).is_err() || wait(second).is_err() || fake.take().len() != 1 {
                return Err("queued commands did not complete in turn");
            }
        }
        fake.0.lock().stuck = true;
        dev.__set_timeout_ms_for_test(20);
        let mut out = [0x55u8; 4];
        if wait(dev.command(0xa7, 0, &[1], &mut out)) != Err(ETIMEDOUT) || out != [0x55; 4] {
            return Err("stuck busy not -ETIMEDOUT");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/platform/intel_scu_ipc", smoke_scu_ipc_outcomes);

/// One IPC device: a second is `-EBUSY`. The class device is
/// `intel_scu_ipc` in its parent's `intel_scu_ipc/` directory with an
/// empty `uevent`, linked from `/sys/class/intel_scu_ipc`; unregistering
/// removes it and the device handle.
fn smoke_scu_ipc_registration() -> TestResult {
    reset();
    let r = (|| {
        let platform =
            get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
        let pdev = get_or_create_child(&platform, "INTC1026:00");
        let (_fake, dev) = register_fake(Some(&pdev))?;
        if register_fake(None).is_ok() {
            return Err("second IPC device accepted");
        }
        if !intel_scu_ipc_dev_get().is_some_and(|d| Arc::ptr_eq(&d, &dev)) {
            return Err("intel_scu_ipc_dev_get does not return the device");
        }
        let node = pdev
            .get_child("intel_scu_ipc")
            .and_then(|c| c.get_child("intel_scu_ipc"))
            .ok_or("class device missing")?;
        if node.attr_show("uevent").as_deref() != Some("")
            || node.get_symlink("subsystem").as_deref()
                != Some("../../../../../class/intel_scu_ipc")
            || node.get_symlink("device").as_deref() != Some("../../../INTC1026:00")
        {
            return Err("class device attributes wrong");
        }
        let class = class_register("intel_scu_ipc");
        if class.get_symlink("intel_scu_ipc").as_deref()
            != Some("../../devices/platform/INTC1026:00/intel_scu_ipc/intel_scu_ipc")
        {
            return Err("class link wrong");
        }
        intel_scu_ipc_unregister(&dev);
        if intel_scu_ipc_dev_get().is_some()
            || pdev.get_child("intel_scu_ipc").is_some()
            || class.get_symlink("intel_scu_ipc").is_some()
        {
            return Err("unregister left state behind");
        }
        Ok(())
    })();
    finish(r)
}
kernel_test_in!("drivers/platform/intel_scu_ipc", smoke_scu_ipc_registration);

/// `platform_get_resource(.., IORESOURCE_MEM, 0)` and
/// `platform_get_irq_optional(.., 0)` over decoded `_CRS` items.
fn smoke_scu_ipc_crs_resources() -> TestResult {
    let items = vec![
        ResourceItem::FixedIo {
            base: 0x60,
            length: 1,
        },
        ResourceItem::ExtendedIrq {
            flags: 0,
            gsis: narf_aml::shared_vec_of([0x12]),
        },
        ResourceItem::Memory32Fixed {
            info: 1,
            base: 0xfe00_0000,
            length: 0x2000,
        },
        ResourceItem::Memory32Fixed {
            info: 1,
            base: 0xfe10_0000,
            length: 0x1000,
        },
    ];
    if first_memory_resource(&items) != Some((0xfe00_0000, 0x2000))
        || first_irq(&items) != Some(0x12)
    {
        return TestResult::Fail("first memory / IRQ resource");
    }
    let legacy = vec![ResourceItem::Irq {
        mask: 1 << 9,
        flags: None,
    }];
    if first_memory_resource(&legacy).is_none() && first_irq(&legacy) == Some(9) {
        TestResult::Pass
    } else {
        TestResult::Fail("legacy IRQ / no memory")
    }
}
kernel_test_in!(
    "drivers/platform/intel_scu_ipc",
    smoke_scu_ipc_crs_resources
);
