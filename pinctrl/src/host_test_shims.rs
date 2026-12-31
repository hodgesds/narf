//! Host-only definitions for the arch hooks the pinctrl lib-test
//! binary links against, via `narf-firmware-fdt` -> `narf-lib`.
//! Same technique and rationale as
//! `firmware/fdt/src/host_test_shims.rs`: inert stand-ins, test
//! only (`#[cfg(test)]`), never compiled into the kernel, so they
//! cannot collide with `arch`'s definitions at kernel link time.

#![allow(dead_code)]

/// Single-CPU host: CPU id 0 (the BSP).
#[no_mangle]
extern "Rust" fn narf_arch_cpu_id() -> usize {
    0
}

/// No domain scopes on host: 0 (`DomainId::FRAME`).
#[no_mangle]
extern "Rust" fn narf_arch_current_domain() -> u8 {
    0
}

/// Shared-allocation windows: one heap on host, nothing to open.
#[no_mangle]
extern "Rust" fn narf_arch_shared_alloc_enter() {}

/// See [`narf_arch_shared_alloc_enter`].
#[no_mangle]
extern "Rust" fn narf_arch_shared_alloc_exit() {}

/// Allocation routing exchange: nothing to exchange on host.
#[no_mangle]
extern "Rust" fn narf_arch_routing_neutral() -> u16 {
    0
}

/// See [`narf_arch_routing_neutral`].
#[no_mangle]
extern "Rust" fn narf_arch_routing_restore(_saved: u16) {}
