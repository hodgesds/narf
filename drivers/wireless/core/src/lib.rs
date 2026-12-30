// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared surface for NARF Wi-Fi drivers.
//!
//! The driver-agnostic helpers factored out of the `narf-drivers-wireless`
//! facade so per-driver crates depend on this crate rather than on the facade
//! that aggregates them — the same split `narf-drivers-net-core` provides for
//! the NIC drivers, so no driver crate forms a cycle with the facade.
//!
//! The facade re-exports both modules, so existing `crate::firmware_asset` /
//! `crate::future_heap` references in the still-inlined drivers are
//! unaffected.

#![no_std]
#![feature(arbitrary_self_types)]

extern crate alloc;

pub mod firmware_asset;
pub mod future_heap;
pub mod watchdog_work;
pub mod wps_eap_wsc_reassembly;
pub mod wps_eapol_routing;
pub mod wps_pbc_window;
pub mod wps_selected_registrar;
