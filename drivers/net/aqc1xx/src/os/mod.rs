// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The driver's OS facade: every kernel service the Linux-ported files
//! reach, under the kernel crates' own names.
//!
//! Each driver file that names a kernel crate imports that name from here
//! (`use crate::os::{narf_net, narf_time};`), so its body is the same text
//! in both builds:
//!
//! - **built in** ([`builtin`]): the names *are* the kernel crates
//!   (`pub(crate) use ::narf_net;`), so the imports change nothing;
//! - **loadable module** (`module/`): kernel-free stand-ins of the same
//!   names, holding the subset of each API the module-built files use,
//!   implemented over the C KABI (`modules/src/kabi.rs`) and
//!   `narf-module-rt` (heap, locks, clock, executor). Register IO and
//!   unplug detection, waits and sleeps, coherent DMA, MSI-X / MSI
//!   vectors and their handlers, PCI config / identity / command, the
//!   timers and tasks, netif publication, RX, TX and link, the console.
//!   A framework the KABI cannot reach is a typed refusal there (see
//!   `module/mod.rs`), never a parallel surface.
//!
//! The fixtures (`*_tests.rs`, `macsec/tests.rs`) are compiled only
//! into the built-in driver and keep naming the kernel crates directly.

#[cfg(feature = "builtin")]
mod builtin;
#[cfg(feature = "builtin")]
pub(crate) use builtin::*;

#[cfg(all(feature = "module", not(feature = "builtin")))]
pub(crate) mod module;
#[cfg(all(feature = "module", not(feature = "builtin")))]
pub(crate) use module::*;
