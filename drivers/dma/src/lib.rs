// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.4-rc5): drivers/dma/dmaengine.c,
// drivers/dma/virt-dma.c, drivers/dma/of-dma.c, drivers/dma/dmatest.c,
// include/linux/dmaengine.h.
//   https://github.com/torvalds/linux/tree/v7.4-rc5/drivers/dma
// Linux kernel credits: see LICENSES.md.

//! DMA engine core (Linux `dmaengine`).
//!
//! Before this crate every NARF driver that drove a DMA
//! controller did so privately: the BCM2835 DMA driver says as
//! much ("there is no dmaengine core"), and a peripheral driver
//! that wanted a channel had to know which controller sat beside
//! it. This crate is the shared layer Linux has in
//! `drivers/dma`:
//!
//! - **Providers** ([`Provider`], [`register`]): a controller
//!   driver describes its channels and capabilities
//!   ([`ProviderInfo`]), translates transfers into hardware
//!   descriptors and starts them. The core supplies what Linux's
//!   `virt-dma` helper gives most drivers: per-channel
//!   submitted → issued → active queues, cookie assignment and
//!   completion, callbacks run outside the lock, terminate,
//!   pause/resume and residue reporting.
//! - **Clients** ([`request_channel`], [`request_shared`],
//!   [`Channel`]): take a channel by capability and filter, by
//!   device name, or by devicetree `dmas`/`dma-names`
//!   ([`dt::request_named`]); prepare memcpy, memset, slave
//!   scatter-gather and cyclic transfers; `submit`,
//!   `issue_pending`, then poll `tx_status` or await
//!   [`Channel::wait`].
//! - **dmatest** ([`dmatest`]): the memory-to-memory self-test
//!   Linux runs against any memcpy channel.
//!
//! What this crate does not do: it allocates no DMA memory (callers
//! pass bus addresses from `narf_io` buffers), it does not split a
//! request longer than the device's segment limit (that is
//! refused), and it has no async_tx operation chaining (XOR/PQ
//! offload for RAID), which has no NARF consumer.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod client;
pub mod dmatest;
pub mod dt;
pub mod engine;
pub mod types;

pub use client::{
    request_by_name, request_channel, request_shared, Channel, ChannelInfo, Completion,
    TxDescriptor,
};
pub use engine::{
    device_by_name, device_by_phandle, devices, register, unregister, Callback, DmaDevice, HwDesc,
    Provider, ProviderInfo, Started, Xlate,
};
pub use types::{
    BusWidth, Caps, Cookie, Direction, Directions, DmaError, DmaStatus, Segment, SlaveConfig,
    Transfer, TxState,
};

/// Fixture provider shared by this crate's smokes and by provider
/// crates that want a reference engine to compare against.
#[cfg(feature = "kernel-test")]
pub mod model;

#[cfg(feature = "kernel-test")]
#[path = "dma_tests.rs"]
mod tests;
