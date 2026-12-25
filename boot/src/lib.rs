// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-boot — bootloader handoff.
//!
//! Spec: `boot/specification/spec.md`. Stage 1 ships the BootInfo types and
//! a bounded handoff parser: reject malformed or oversized memory maps,
//! validate non-overlap and address arithmetic, preserve protocol-owned
//! firmware pointers, and hand normalized data to `frame/`.
//!
//! **Deviation from spec §5 noted:** the spec pins Limine as the sole
//! Stage-1 bootloader on x86_64, but `cargo narf run run` targets QEMU's
//! `-kernel` path which supports multiboot2 natively. Stage 1 uses
//! multiboot2; Limine's UEFI application converts its firmware handoff to
//! that same protocol, and the OVMF path is exercised by `cargo narf build iso-boot`.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod args;
pub mod bgrt;
pub mod bzimage;
pub mod dtb_crc;
pub mod e820_map;
pub mod esrt;
pub mod firmware;
pub mod info;
pub mod kexec_state;
pub mod memattr;
pub mod psci_conduit;
pub mod tpm_eventlog;

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

pub use args::KernelCmdline;
pub use firmware::{
    efi_config_tables, find_efi_config_table, firmware_handoff, kexec_firmware, EfiConfigTables,
    FirmwareHandoff, KexecFirmware, SmbiosEntryCopy,
};
pub use info::{validate_memory_map, BootError, BootInfo, MemRegion, MemRegionKind, RawBootInfo};
pub use narf_boot_protocol::bzimage as bzimage_protocol;
pub use narf_boot_protocol::kexec;
pub use narf_boot_protocol::{kexec_admission, kexec_execute, kexec_purgatory};

/// Set by `parse_raw` when another kernel handed over.
static AFTER_KEXEC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
pub(crate) fn record_after_kexec() {
    AFTER_KEXEC.store(true, core::sync::atomic::Ordering::Release);
}

/// Whether another kernel ran before this one and handed over by
/// kexec, so that devices may still hold that kernel's state. Known for
/// the bzImage handoff on x86_64, from the loader ID in the zero page.
/// False for every other entry: a kexec through the multiboot2 header is
/// not told from a boot loader, and aarch64 has no kexec entry yet.
pub fn after_kexec() -> bool {
    AFTER_KEXEC.load(core::sync::atomic::Ordering::Acquire)
}

/// Bootloader-supplied kernel command-line as a `&'static str`.
/// Empty before the per-arch `parse_raw` runs, or when the loader
/// passed no cmdline.
///
/// This is the raw string. Consumers that want to interrogate
/// individual tokens must go through the single structured parser —
/// [`args()`] / [`KernelCmdline`] — rather than re-splitting it inline;
/// that is the one place the tokenizing and key/value rules live.
///
/// Recognized tokens today (see the module docs on [`args`]): `safe_mode`,
/// `stop_at=<stage>`, `nosmp`, `root=<spec>`, `init=<path>`, `no_redis`,
/// `hugepages_2m=N`, `hugepages_1g=N`, `mt_echo_threads=N`,
/// `rcu_stall_panic`, `mitigations=<off|auto|auto,nosmt>[,<vector>...]`,
/// `spec_store_bypass_disable=<mode>`,
/// `nospec_store_bypass_disable`, plus feature-gated `trace_comm=`, `test_subsystem=`,
/// `test_subsystem_exclude=`, `bpf_bench[_n]`, `bpf_fuzz_{n,seed,trace}`.
/// Unknown tokens are ignored
/// and never abort boot; the full string is still exposed via
/// `/proc/cmdline` for userspace (systemd's own `systemd.*` params).
#[cfg(target_arch = "x86_64")]
pub fn cmdline() -> &'static str {
    x86_64::cmdline()
}

/// The bootloader cmdline wrapped in the structured [`KernelCmdline`]
/// parser. This is the entry point every in-kernel consumer should use:
///
/// ```ignore
/// if narf_boot::args().has_flag("nosmp") { /* ... */ }
/// let comm = narf_boot::args().value("trace_comm");
/// ```
///
/// The wrapper is zero-copy (it borrows the same `&'static str`
/// [`cmdline`] returns), so calling it per-lookup is free.
#[must_use]
pub fn args() -> KernelCmdline<'static> {
    KernelCmdline::new(cmdline())
}

#[cfg(target_arch = "aarch64")]
pub fn cmdline() -> &'static str {
    aarch64::cmdline()
}

/// Architectures with no cmdline source yet.
///
/// aarch64 got a real one above: it always parsed `/chosen/bootargs` into a
/// static buffer for `BootInfo::cmdline`, but this dispatcher had no aarch64 arm
/// and returned `""`, so every cmdline flag was inert there. `stop_at=` and
/// `safe_mode` silently did nothing, and `cargo narf test test --subsystem <name>`
/// appeared to filter nothing — the harness passes the filter through
/// `-append`, the kernel read an empty string, and `run_all_and_exit()` ran the
/// whole suite while still reporting success.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn cmdline() -> &'static str {
    ""
}
