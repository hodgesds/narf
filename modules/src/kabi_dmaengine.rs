// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF references: drivers/dma/src/engine.rs, modules/src/kabi_crypto.rs,
// drivers/crypto/ccp/src/ccp.rs (register_dma).
// Related Linux source (v7.3-rc4): drivers/dma/dmaengine.c
// (dma_async_device_register, dma_async_device_unregister),
// drivers/crypto/ccp/ccp-dmaengine.c (ccp_dmaengine_register).
// Linux kernel credits: see LICENSES.md.

//! DMA engine memcpy channels provided by loadable modules — the
//! module side of `dma_async_device_register` for a driver built as
//! `m`, as Linux's CCP offers its passthrough engine through
//! `ccp-dmaengine.c`.
//!
//! A module registers a named memcpy device of `channels` channels for
//! one of its bound PCI devices, served by
//! `extern "C" fn(cookie, ch, dst, src, len) -> i32`
//! ([`MemcpyCallback`]). The kernel wraps it in a
//! `narf_drivers_dma::Provider` that runs each descriptor through the
//! callback synchronously (`Started::Done`): the callback returns once
//! the copy has finished, 0 for success, a negative errno otherwise.
//! `dst` and `src` are the client's bus addresses, never kernel
//! pointers.
//!
//! The callback runs through `call_in_module_context` with the channel
//! lock held (interrupts off), so it must finish by polling. It is
//! refused (the transfer fails) once the module is going away, once the
//! device context it was registered for is retired, and from inside
//! the owner's own export call. Unregistering, the device going away
//! or the module unloading terminates every channel; clients still
//! holding one get `DmaError::Gone`.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_drivers_dma::{
    Caps, Directions, DmaDevice, DmaError, HwDesc, Provider, ProviderInfo, Started, Transfer,
};
use narf_lib::sync::IrqSafeSpinLock;

/// ABI version a module passes to [`register_memcpy`].
pub const VERSION: u32 = 1;
/// Most channels one registration may ask for.
pub const MAX_CHANNELS: u32 = 16;
/// Bytes of a device name.
pub const NAME_LEN: usize = 64;

/// `extern "C" fn(cookie, ch, dst, src, len) -> i32`: copy `len`
/// bytes from bus address `src` to bus address `dst` on channel `ch`
/// and return when done; 0 or a negative errno.
pub type MemcpyCallback = extern "C" fn(u64, u32, u64, u64, u64) -> i32;

/// Invalid argument.
pub const EINVAL: i32 = -22;
/// Name already registered.
pub const EEXIST: i32 = -17;
/// Unknown handle.
pub const ENOENT: i32 = -2;
/// Handle owned by another module.
pub const EPERM: i32 = -1;
/// Device context not (or no longer) the caller's.
pub const ENODEV: i32 = -19;

/// The kernel side of one module memcpy device.
struct ModDma {
    owner: u64,
    token: u64,
    callback: usize,
    cookie: u64,
    live: AtomicBool,
}

impl Provider for ModDma {
    fn prepare(&self, _ch: u32, xfer: &Transfer) -> Result<HwDesc, DmaError> {
        match *xfer {
            Transfer::Memcpy { dst, src, len } => {
                if len == 0 || dst.checked_add(len).is_none() || src.checked_add(len).is_none() {
                    return Err(DmaError::Invalid);
                }
                Ok(alloc::boxed::Box::new((dst, src, len)))
            }
            _ => Err(DmaError::Unsupported),
        }
    }

    fn start(&self, ch: u32, desc: &mut HwDesc) -> Result<Started, DmaError> {
        let &(dst, src, len) = desc
            .downcast_ref::<(u64, u64, u64)>()
            .ok_or(DmaError::Invalid)?;
        if !self.live.load(Ordering::Acquire) {
            return Err(DmaError::Gone);
        }
        let kernel = self.owner == crate::symbols::KERNEL_MODULE_ID.0;
        if !kernel
            && (crate::symbols::current_execution_id().0 == self.owner
                || !narf_bus::driver_match::module_device_live(self.owner, self.token))
        {
            // Inside the owner's own export call, or its device is gone.
            return Ok(Started::Done(Err(DmaError::Transfer)));
        }
        // SAFETY: `callback_ok` placed the address in the owner's image
        // at registration and the registration promised this
        // signature; `call_in_module_context` refuses once the module
        // is no longer Live, so the text is mapped for the call.
        let cb: MemcpyCallback =
            unsafe { core::mem::transmute::<usize, MemcpyCallback>(self.callback) };
        let cookie = self.cookie;
        let rc = crate::call_in_module_context(self.owner, || cb(cookie, ch, dst, src, len));
        Ok(Started::Done(if rc == 0 {
            Ok(())
        } else {
            Err(DmaError::Transfer)
        }))
    }

    fn stop(&self, _ch: u32) {
        // Descriptors complete inside `start`; nothing is left running.
    }
}

struct Entry {
    owner: u64,
    token: u64,
    handle: u64,
    dev: Arc<DmaDevice>,
    provider: Arc<ModDma>,
}

static ENTRIES: IrqSafeSpinLock<Vec<Entry>> = IrqSafeSpinLock::new(Vec::new());
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

/// Register `owner`'s memcpy device `name` of `channels` channels for
/// its device context `token`, segments up to `max_segment` bytes,
/// served by `callback(cookie, ..)` (Linux
/// `dma_async_device_register` with `DMA_MEMCPY`). Returns the handle.
///
/// The kernel's own id (tests) is trusted and needs no device.
pub fn register_memcpy(
    owner: u64,
    token: u64,
    name: &str,
    channels: u32,
    max_segment: u64,
    callback: usize,
    cookie: u64,
) -> Result<u64, i32> {
    let kernel = owner == crate::symbols::KERNEL_MODULE_ID.0;
    if name.is_empty()
        || name.len() > NAME_LEN
        || !name.bytes().all(|b| b.is_ascii_graphic())
        || !(1..=MAX_CHANNELS).contains(&channels)
        || max_segment == 0
        || !crate::kabi_crypto::callback_ok(owner, callback)
    {
        return Err(EINVAL);
    }
    if !kernel && !narf_bus::driver_match::module_device_live(owner, token) {
        return Err(ENODEV);
    }
    let provider = Arc::new(ModDma {
        owner,
        token,
        callback,
        cookie,
        live: AtomicBool::new(true),
    });
    let info = ProviderInfo {
        name: String::from(name),
        caps: Caps::MEMCPY,
        directions: Directions::of(&[]),
        channels,
        max_segment,
        phandle: None,
    };
    // Hold the table across the core registration so a concurrent
    // retire cannot miss the new device.
    let mut entries = ENTRIES.lock();
    let dev = narf_drivers_dma::register(info, provider.clone()).map_err(|e| match e {
        DmaError::Busy => EEXIST,
        _ => EINVAL,
    })?;
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    entries.push(Entry {
        owner,
        token,
        handle,
        dev,
        provider,
    });
    Ok(handle)
}

fn drop_entry(e: &Entry) {
    e.provider.live.store(false, Ordering::Release);
    narf_drivers_dma::unregister(&e.dev);
}

/// Remove `owner`'s memcpy device `handle` (Linux
/// `dma_async_device_unregister`).
pub fn unregister(owner: u64, handle: u64) -> i32 {
    let e = {
        let mut entries = ENTRIES.lock();
        let Some(i) = entries.iter().position(|e| e.handle == handle) else {
            return ENOENT;
        };
        if entries[i].owner != owner {
            return EPERM;
        }
        entries.remove(i)
    };
    drop_entry(&e);
    0
}

fn retire_where(pred: impl Fn(&Entry) -> bool) {
    let gone: Vec<Entry> = {
        let mut all = ENTRIES.lock();
        let (gone, rest) = core::mem::take(&mut *all)
            .into_iter()
            .partition(|e| pred(e));
        *all = rest;
        gone
    };
    for e in &gone {
        drop_entry(e);
    }
}

/// Drop every device `owner` registered (module unload or failed
/// init).
pub fn retire_owner(owner: u64) {
    retire_where(|e| e.owner == owner);
}

/// `owner`'s device context `token` went away: drop the devices
/// registered for it.
pub fn retire_token(owner: u64, token: u64) {
    retire_where(|e| e.owner == owner && e.token == token);
}

#[path = "kabi_dmaengine_tests.rs"]
mod tests;
