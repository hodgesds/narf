// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host-only definitions for the kernel-provided symbols the
//! input lib-test binary links against.
//!
//! On a kernel target the linker scripts (`build/linker/*.ld`)
//! define the `__text_start` / `__build_id_note_*` /
//! `__kallsyms_*` / `__kernel_phys_bounds` / `_text` anchors,
//! and `frame/src/bare_main.rs` defines the `#[no_mangle]`
//! NUMA topology hooks. The host `cargo test` binary has
//! neither, but the lib-test link still pulls in the
//! referencing code from transitive dependencies
//! (`narf-filesystem`'s sysfs NUMA and build-ID readers,
//! `narf-memory`'s KASLR paths, `narf-observability`'s
//! kallsyms lookup), so without stand-ins the test binary
//! fails to link even though no input test calls those paths.
//!
//! This module supplies inert stand-ins so the link succeeds,
//! mirroring `drivers/usb/src/host_test_shims.rs`. It is
//! test-only (`#[cfg(test)]` in `lib.rs`): it is never
//! compiled into the kernel driver, so it cannot collide with
//! `frame`'s definitions at kernel link time, and it changes
//! no production behavior. Values mirror the no-topology /
//! no-SRAT behavior `frame` reports — one node, local
//! distance 10 / remote 20, unknown CPU node (`u32::MAX`,
//! which `filesystem::sysfs` maps to `None`), and empty
//! build-ID / kallsyms ranges.

#![allow(dead_code)]

/// Physical bounds of the kernel image, as the linker script
/// emits them. Zeroed: the KASLR paths that read them never
/// run under the host test harness.
#[no_mangle]
static __kernel_phys_bounds: [u64; 2] = [0; 2];

/// Start of the kernel `.text` section, as the linker script
/// emits it. Zeroed: the host test binary has no kernel image
/// layout, and the paths that read it never run here.
#[no_mangle]
static __text_start: u8 = 0;

/// Kernel text base, as the linker script emits it. Zeroed,
/// matching `__text_start`.
#[no_mangle]
static _text: u8 = 0;

/// Bounds of the GNU build-ID note, as the linker script
/// emits them. Equal addresses give `kernel_notes_read` an
/// empty note, matching a binary with no build-ID note.
#[no_mangle]
static __build_id_note_start: u8 = 0;
#[no_mangle]
static __build_id_note_end: u8 = 0;

/// Bounds of the kallsyms table, as the linker script emits
/// them. Equal addresses give symbol lookup an empty table
/// on host; that path never runs under the input test
/// harness.
#[no_mangle]
static __kallsyms_start: u8 = 0;
#[no_mangle]
static __kallsyms_end: u8 = 0;

/// CPU → NUMA node, or `u32::MAX` when the CPU has no SRAT
/// proximity entry (so sysfs can distinguish "node 0" from
/// "unknown"). No SRAT on host → unknown, exactly as
/// `frame/src/bare_main.rs` reports.
#[no_mangle]
extern "Rust" fn narf_cpu_node_opt(_cpu: u32) -> u32 {
    u32::MAX
}

/// NUMA distance between two nodes (Linux `node_distance`,
/// scaled so local == 10). Single-node host: 10 same-node,
/// 20 cross-node, as `frame` reports with no SLIT matrix.
#[no_mangle]
extern "Rust" fn narf_node_distance(from: u32, to: u32) -> u32 {
    if from == to {
        10
    } else {
        20
    }
}

/// Number of NUMA nodes in the firmware-described topology.
/// No SRAT on host → single node, as `frame` reports
/// (floored at 1).
#[no_mangle]
extern "Rust" fn narf_numa_node_count() -> u32 {
    1
}
