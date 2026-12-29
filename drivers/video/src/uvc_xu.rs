// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Requests of an ioctl to an Extension Unit of a camera
//! (`struct uvc_xu_control_query` of Linux v7.4), which the driver that has
//! the camera answers.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;

const ENODEV: i64 = 19;
const ENOTTY: i64 = 25;

/// One request for one control of a unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XuQuery {
    pub unit: u8,
    pub selector: u8,
    /// `SET_CUR` or one of the `GET_*` of [`crate::uvc::control`].
    pub request: u8,
    /// As long as the caller says that the control is. Only `SET_CUR` sends
    /// what it holds.
    pub data: Vec<u8>,
}

/// The data of the control after the request, as long as that of the query,
/// or a positive errno.
pub type XuFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, i64>> + Send>>;

/// How the driver of `/dev/video<N>` carries out a request, by that number.
pub type XuHook = fn(usize, XuQuery) -> XuFuture;

/// Let `hook` answer for `/dev/video<index>`. False if there is no such node.
pub fn set_hook(index: usize, hook: XuHook) -> bool {
    let device = crate::devfs_bridge::get_device(index);
    device.is_some_and(|device| {
        device.lock().xu_hook = Some(hook);
        true
    })
}

/// Carry out `query` at the camera of `/dev/video<index>`
/// (`uvc_xu_ctrl_query`). `ENOTTY` if it is no USB camera.
pub async fn query(index: usize, query: XuQuery) -> Result<Vec<u8>, i64> {
    let device = crate::devfs_bridge::get_device(index).ok_or(ENODEV)?;
    let hook = device.lock().xu_hook;
    hook.ok_or(ENOTTY)?(index, query).await
}
