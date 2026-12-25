// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Network block devices (Linux `nbd`): `/dev/nbd<N>` is a disk that a program
//! at the other end of a socket serves, such as `nbd-server` on another
//! machine or `qemu-nbd` on this one, which serves disk images that way.
//!
//! A user program (`nbd-client`, `qemu-nbd -c`) connects to the server, agrees
//! with it on what is served, and hands the socket to the kernel, by ioctl on
//! the device or over netlink. All I/O goes over the socket from then on.
//!
//! * [`proto`]: the messages.
//! * [`queue`]: the connections and the requests under way.
//! * [`device`]: the devices, their set-up and the tasks of a connection.
//! * [`disk`]: the disk that the block layer sees.
//! * [`node`], [`genl`], [`attrs`]: `/dev`, netlink, sysfs and debugfs.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod attrs;
pub mod device;
pub mod disk;
pub mod genl;
pub mod node;
pub mod proto;
pub mod queue;
#[cfg(feature = "kernel-test")]
mod tests;
pub mod wait;

/// `nbd_init`.
pub fn register() {
    if device::init() {
        node::register();
        attrs::register();
        genl::register();
    }
}
