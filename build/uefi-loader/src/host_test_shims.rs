// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Definitions for the arch hooks the UEFI-loader test binary and
//! firmware link against (#3095, #3124).
//!
//! On a kernel target `arch/src/lib.rs` defines the `#[no_mangle]`
//! `narf_arch_cpu_id` / `narf_arch_current_domain` hooks (the
//! per-arch CPU-id read and the current-domain byte), and `narf-lib`
//! calls them through the `extern "Rust"` declarations in
//! `lib/src/percpu.rs` and `lib/src/assert.rs`. The host `cargo test`
//! binary has no `narf-arch` in its dependency closure — this crate
//! depends on `narf-firmware-fdt` (added by #3095), which depends on
//! `narf-lib` and `narf-kernel-test` — but the link still pulls in
//! the referencing code: `narf-lib`'s `mod tests`
//! (`lib/src/lib.rs`) is compiled unconditionally, so its
//! `smoke_lib_current_domain_hook`,
//! `smoke_lib_assert_in_domain_passes_on_frame`, and `smoke_percpu_*`
//! smokes are present in the `rlib` and call the hooks. In a
//! dependency (non-`test`) build of `narf-lib` the `#[cfg(not(test))]`
//! `extern "Rust"` declarations are active, so the symbols must exist
//! at link time.
//!
//! The `firmware/fdt` crate ships the same stand-ins in
//! `firmware/fdt/src/host_test_shims.rs` (#2151), but that module is
//! `#[cfg(test)]` in the FDT lib, so it is compiled only into the
//! FDT lib-test binary — not into the `rlib` a downstream test
//! binary links. Each test binary links its own copy (the same
//! technique as `drivers/usb/src/host_test_shims.rs`, #2139/#2150).
//!
//! This module supplies inert stand-ins so the link succeeds. It is
//! compiled into the host test binary and into the UEFI loader
//! firmware (`#[cfg(any(test, target_os = "uefi"))]` in `main.rs`).
//! The firmware leg needs it too: the aarch64 loader calls
//! `narf-firmware-fdt` writer functions, so `narf-lib` is live in the
//! firmware link, and the `#[used]` test registry keeps the smoke
//! functions that call these hooks — without this module the aarch64
//! iso-boot link fails with undefined `narf_arch_cpu_id` /
//! `narf_arch_current_domain` (#3124). It cannot collide with `arch`'s
//! definitions: the loader never links `narf-arch`, so these are the
//! only definitions in the firmware link, and it changes no production
//! behavior. Values mirror the Stage-2 single-CPU behavior `arch`
//! reports — CPU id 0 (BSP; `arch/src/lib.rs::narf_arch_cpu_id`) and
//! domain 0 (`DomainId::FRAME`, the initial `ROUTING` value
//! `arch/src/routing.rs::narf_arch_current_domain` returns) — the same
//! values `narf-lib`'s own `#[cfg(test)]` hook bodies return
//! (`lib/src/percpu.rs::narf_arch_cpu_id_hook`,
//! `lib/src/assert.rs::current_domain`).
//!
//! Neither the loader unit tests nor the firmware execute the
//! referencing paths (they are `narf-lib` smokes the loader never
//! calls); the definitions exist only to satisfy the linker.

#![allow(dead_code)]

/// ID of the CPU currently executing this code. Single-CPU host:
/// 0 (the BSP), as `arch` reports before AP bring-up populates
/// per-CPU ids.
#[no_mangle]
extern "Rust" fn narf_arch_cpu_id() -> usize {
    0
}

/// The domain byte this CPU is currently reporting. No domain scopes
/// on host: 0 (`DomainId::FRAME`), as `arch` reports from its
/// zero-initialised `ROUTING` table.
#[no_mangle]
extern "Rust" fn narf_arch_current_domain() -> u8 {
    0
}

/// Shared-allocation windows. Host tests have one heap, so there is nothing to
/// open or close.
#[no_mangle]
extern "Rust" fn narf_arch_shared_alloc_enter() {}

/// See [`narf_arch_shared_alloc_enter`].
#[no_mangle]
extern "Rust" fn narf_arch_shared_alloc_exit() {}

/// The kernel's own allocation routing, for a call that one CPU makes on
/// another. Nothing to exchange here.
#[no_mangle]
extern "Rust" fn narf_arch_routing_neutral() -> u16 {
    0
}

/// See [`narf_arch_routing_neutral`].
#[no_mangle]
extern "Rust" fn narf_arch_routing_restore(_saved: u16) {}
