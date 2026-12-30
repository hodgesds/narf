// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1997-2000, 2008 Pavel Machek <pavel@ucw.cz>
// SPDX-FileCopyrightText: 2000-2002 Steven Whitehouse, James Bottomley, Jens Axboe and others
//
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/block/nbd.c
// Modified 2026-12-24: rewritten in Rust for NARF on its /dev nodes.
// Linux kernel credits: see LICENSES.md.

//! `/dev/nbd<N>`: a block device node that also takes the set-up ioctls, with
//! an open count. It is there whether the device is connected or not.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_block::registry::{BlockDeviceSync, BlockIoError};
use narf_filesystem::devfs::{linux_makedev, register_provider, DeviceProvider};
use narf_filesystem::devfs_block::{register_blkdev, BlockFile, BlockMajor};
use narf_filesystem::{FileOps, FileType, FsError, FsFuture, IoctlContext, Stat};

use crate::device::{self, Device, Opener};
use crate::queue::DEFAULT_BLOCK_SIZE;

/// What an unconnected device is to the block layer.
struct NoDisk;

impl BlockDeviceSync for NoDisk {
    fn lba_size(&self) -> u32 {
        DEFAULT_BLOCK_SIZE
    }
    fn capacity(&self) -> u64 {
        0
    }
    fn read(&self, _: u64, _: u16, _: &mut [u8]) -> Result<(), BlockIoError> {
        Err(BlockIoError::DriverError)
    }
    fn write(&self, _: u64, _: u16, _: &[u8]) -> Result<(), BlockIoError> {
        Err(BlockIoError::DriverError)
    }
}

/// The node, or an open file of it.
pub struct NbdFile {
    device: Arc<Device>,
    opened: Option<Opener>,
}

impl core::fmt::Debug for NbdFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NbdFile")
            .field("device", &self.device)
            .field("open", &self.opened.is_some())
            .finish()
    }
}

impl NbdFile {
    fn block_file(&self) -> BlockFile {
        let name = self.device.name;
        let dev = narf_block::find_block_device(name).unwrap_or_else(|| TcbArc::new(NoDisk));
        let mut file = BlockFile::from_dev(dev);
        file.rdev = self.rdev();
        file.name = Some(name.to_string());
        file
    }
}

impl FileOps for NbdFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { self.block_file().read(offset, buf).await }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { self.block_file().write(offset, buf).await }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn fsync<'a>(&'a self, datasync: bool) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { self.block_file().fsync(datasync).await }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.block_file().stat()
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.block_file().owners()
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { self.block_file().set_owners(uid, gid).await }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { self.block_file().set_perms(perms).await }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let (major, minor) = device::device_number(self.device.name).unwrap_or((device::MAJOR, 0));
        linux_makedev(major, minor)
    }

    fn swap_device(&self) -> Option<TcbArc<dyn BlockDeviceSync>> {
        self.block_file().swap_device()
    }

    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.block_file().ino()
    }

    fn poll_readiness(&self) -> u32 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT
    }

    fn can_poll(&self) -> bool {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        true
    }

    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        Ok(Some(TcbArc::new(Self {
            device: self.device.clone(),
            opened: Some(self.device.open()?),
        })))
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_1
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move {
            if cmd >> 8 & 0xff != 0xab {
                return self.block_file().ioctl_user_scoped(cmd, arg, context).await;
            }
            let opened = self.opened.as_ref().ok_or(FsError::NoDeviceAddress)?;
            self.device.ioctl(&opened.config, cmd, arg, context).await
        })
    }
}

pub(crate) fn lookup(name: &str) -> Option<TcbArc<dyn FileOps>> {
    Some(TcbArc::new(NbdFile {
        device: device::by_name(name)?,
        opened: None,
    }))
}

fn enumerate() -> Vec<(String, FileType)> {
    let devices = device::devices();
    let node = |d: &Arc<Device>| (d.name.to_string(), FileType::Block);
    devices.iter().map(node).collect()
}

/// `register_blkdev`, and the nodes.
pub fn register() {
    register_blkdev(BlockMajor {
        major: device::MAJOR,
        name: "nbd",
        number: device::device_number,
    });
    register_provider(DeviceProvider {
        name: "nbd",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
}
