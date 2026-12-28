// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wake-on-LAN of a loadable wired driver, over the KABI: the `power/wakeup`
//! flag of the PCI function and the two ethtool operations. The built-in
//! drivers have the same in `core/src/wake.rs`.

unsafe extern "C" {
    /// KSYMTAB: `op` 4 is `device_set_wakeup_enable(arg)`.
    fn narf_pci_pm_op(dev: u64, op: u32, arg: u32) -> i32;
    /// KSYMTAB: the ethtool operations of an interface.
    fn narf_netif_set_ethtool_callback(
        dev: u64,
        ifindex: u32,
        version: u32,
        callback: usize,
        cookie: u64,
        priv_names: *const u8,
        priv_len: usize,
    ) -> i32;
}

const PM_OP_SET_WAKEUP_ENABLE: u32 = 4;
/// `CTL_ABI_VERSION`, and two operations with their record, `CWolInfo`: the
/// supported options, the armed ones and a password that no driver here uses.
const CTL_ABI_VERSION: u32 = 2;
const ETH_OP_WOL: u32 = 26;
const ETH_OP_SET_WOL: u32 = 27;
const WOL_INFO_LEN: usize = 16;
const EEXIST: i32 = -17;
const EINVAL: i32 = -22;
const EOPNOTSUPP: i32 = -95;
const ENOBUFS: i32 = -105;

/// `WAKE_*`: the options of ethtool. Not every driver has every one.
mod options {
    #![allow(dead_code)]
    /// A link change.
    pub const WAKE_PHY: u32 = 1 << 0;
    /// A frame to the station address.
    pub const WAKE_UCAST: u32 = 1 << 1;
    /// A multicast frame.
    pub const WAKE_MCAST: u32 = 1 << 2;
    /// A broadcast frame.
    pub const WAKE_BCAST: u32 = 1 << 3;
    /// An ARP request for the address of the interface.
    pub const WAKE_ARP: u32 = 1 << 4;
    /// A magic packet.
    pub const WAKE_MAGIC: u32 = 1 << 5;
}
#[allow(unused_imports)] // Drivers with a list of their own.
pub use options::*;

/// `ethtool_ops.get_wol` and `set_wol` of a driver.
pub trait WakeOnLan {
    /// The supported and the armed options, both `WAKE_*` masks.
    fn wol(&self) -> (u32, u32);
    /// Take new options, or a negative errno. Returns whether the function may
    /// wake the system with them.
    fn set_wol(&self, wolopts: u32) -> Result<bool, i32>;
}

/// The ethtool callback of an interface (`CtlFn`). The cookie is the device
/// token.
pub type Callback = extern "C" fn(u64, u32, *const u8, usize, *mut u8, usize, *mut usize) -> i32;

/// What the kernel gave a [`Callback`].
pub struct Call {
    pub op: u32,
    pub request: *const u8,
    pub request_len: usize,
    pub reply: *mut u8,
    pub reply_cap: usize,
    pub reply_len: *mut usize,
}

/// `device_set_wakeup_enable`. An unchanged flag is no error here; a function
/// that cannot wake answers false.
pub fn set_wakeup_enable(token: u64, enable: bool) -> bool {
    // SAFETY: the KABI checks the token against this module.
    let rc = unsafe { narf_pci_pm_op(token, PM_OP_SET_WAKEUP_ENABLE, enable.into()) };
    rc == 0 || rc == EEXIST
}

/// Give the interface its ethtool operations, and the function the wake flag
/// of the options that are armed from the start.
pub fn offer(
    token: u64,
    ifindex: u32,
    nic: &(impl WakeOnLan + ?Sized),
    callback: Callback,
) -> Result<(), i32> {
    let (_, wolopts) = nic.wol();
    // Linux's drivers ignore the result.
    set_wakeup_enable(token, wolopts != 0);
    // SAFETY: the callback has the KABI signature and stays mapped until the
    // device goes; there are no private flags.
    let rc = unsafe {
        narf_netif_set_ethtool_callback(
            token,
            ifindex,
            CTL_ABI_VERSION,
            callback as *const () as usize,
            token,
            core::ptr::null(),
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
}

/// Answer one ethtool operation of `nic`.
///
/// # Safety
/// `call` holds the arguments that the kernel gave the callback, which runs.
pub unsafe fn answer(token: u64, nic: &(impl WakeOnLan + ?Sized), call: &Call) -> i32 {
    match call.op {
        ETH_OP_WOL => {
            let (supported, wolopts) = nic.wol();
            let mut info = [0u8; WOL_INFO_LEN];
            info[..4].copy_from_slice(&supported.to_ne_bytes());
            info[4..8].copy_from_slice(&wolopts.to_ne_bytes());
            // SAFETY: the kernel lends a writable length and `reply_cap` bytes.
            unsafe {
                call.reply_len.write(WOL_INFO_LEN);
                if call.reply_cap < WOL_INFO_LEN {
                    return ENOBUFS;
                }
                core::ptr::copy_nonoverlapping(info.as_ptr(), call.reply, WOL_INFO_LEN);
            }
            0
        }
        ETH_OP_SET_WOL => {
            if call.request.is_null() || call.request_len != WOL_INFO_LEN {
                return EINVAL;
            }
            let mut wolopts = [0u8; 4];
            // SAFETY: the kernel lends `request_len` readable bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(call.request.add(4), wolopts.as_mut_ptr(), 4);
            }
            match nic.set_wol(u32::from_ne_bytes(wolopts)) {
                Ok(wake) => {
                    set_wakeup_enable(token, wake);
                    0
                }
                Err(error) => error,
            }
        }
        _ => EOPNOTSUPP,
    }
}
