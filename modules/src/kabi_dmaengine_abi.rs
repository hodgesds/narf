// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/dma/dmaengine.c.
// Linux kernel credits: see LICENSES.md.

//! The module DMA engine ABI's plain data. Shared source: the kernel
//! (`kabi_dmaengine.rs`) and a module providing a memcpy channel
//! (`drivers/crypto/ccp/src/algs.rs`) both compile it.

#![allow(dead_code)]

/// ABI version a module passes to `narf_dmaengine_register_memcpy`.
pub const VERSION: u32 = 1;
/// Most channels one registration may ask for.
pub const MAX_CHANNELS: u32 = 16;
/// Bytes of a device name.
pub const NAME_LEN: usize = 64;

/// `extern "C" fn(cookie, ch, dst, src, len) -> i32`: copy `len`
/// bytes from bus address `src` to bus address `dst` on channel `ch`
/// and return when done; 0 or a negative errno.
pub type MemcpyCallback = extern "C" fn(u64, u32, u64, u64, u64) -> i32;
