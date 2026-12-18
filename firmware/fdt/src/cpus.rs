// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! How the firmware wants each secondary CPU started, from `/cpus`.
//!
//! The arm64 CPU binding (`Documentation/devicetree/bindings/arm/cpus.yaml`)
//! gives every `device_type = "cpu"` node an `enable-method`: `"psci"`, or
//! `"spin-table"` with a `cpu-release-addr`, the 64-bit word the parked CPU
//! polls and jumps through once it reads non-zero
//! (`Documentation/arch/arm64/booting.rst`). QEMU virt and most server
//! firmware use PSCI; the Raspberry Pi 3 and 4 firmware parks its
//! secondaries in a spin table and has no `/psci` node at all.
//!
//! Nodes are matched by `reg`, the CPU's MPIDR affinity, compared under the
//! same mask Linux uses (`MPIDR_HWID_BITMASK`): Aff3 and Aff2..Aff0.

use crate::{walk_with_cells, PropIter};

/// MPIDR affinity bits a `/cpus` `reg` carries (Aff3 at [39:32], Aff2..Aff0
/// at [23:0]), as Linux `MPIDR_HWID_BITMASK`.
pub const MPIDR_HWID_MASK: u64 = 0xff_00ff_ffff;

/// A CPU node's `enable-method`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnableMethod {
    /// `"psci"`: started with PSCI `CPU_ON`.
    Psci,
    /// `"spin-table"`, with its `cpu-release-addr` when that is present,
    /// 64 bits wide and non-zero.
    SpinTable { release_addr: Option<u64> },
    /// Some other method, or none: NARF cannot start it.
    Other,
}

/// The `enable-method` of the `/cpus` node whose `reg` is `mpidr` (under
/// [`MPIDR_HWID_MASK`]). `None` when no CPU node has that `reg`.
pub fn enable_method(blob: &[u8], mpidr: u64) -> Option<EnableMethod> {
    let want = mpidr & MPIDR_HWID_MASK;
    let mut out = None;
    walk_with_cells(blob, |path, props, cells| {
        if out.is_some() || path.depth() != 2 || path.segment(0) != Some("cpus") {
            return;
        }
        if !is_cpu(props) {
            return;
        }
        let mut it = props;
        let reg = it
            .find(|&(name, _)| name == "reg")
            .and_then(|(_, value)| reg_value(value, cells.address));
        if reg.map(|r| r & MPIDR_HWID_MASK) == Some(want) {
            out = Some(method_of(props));
        }
    });
    out
}

/// Every spin-table `cpu-release-addr` in `/cpus`, in tree order: the
/// words parked secondaries poll, which must stay out of the frame
/// allocator once the RAM holding them is donated (Linux
/// `smp_spin_table_cpu_prepare` memblock-reserves each release address
/// before the page allocator takes the range). CPUs with another
/// enable-method, or a spin table without a usable address, contribute
/// nothing. `None` when `out` cannot hold them all — the caller must
/// then keep the containing RAM out of the allocator rather than donate
/// a release word it could not reserve.
pub fn copy_spin_table_release_addrs(blob: &[u8], out: &mut [u64]) -> Option<usize> {
    let mut n = 0;
    let mut overflow = false;
    walk_with_cells(blob, |path, props, _cells| {
        if path.depth() != 2 || path.segment(0) != Some("cpus") || !is_cpu(props) {
            return;
        }
        if let EnableMethod::SpinTable {
            release_addr: Some(addr),
        } = method_of(props)
        {
            if n == out.len() {
                overflow = true;
            } else {
                out[n] = addr;
                n += 1;
            }
        }
    });
    (!overflow).then_some(n)
}

fn is_cpu(mut props: PropIter<'_>) -> bool {
    props.any(|(name, value)| name == "device_type" && first_string(value) == Some("cpu"))
}

/// A CPU `reg` of `cells` 32-bit cells (1 or 2 under the binding).
fn reg_value(value: &[u8], cells: u32) -> Option<u64> {
    let bytes = cells as usize * 4;
    if !(4..=8).contains(&bytes) || value.len() < bytes {
        return None;
    }
    Some(
        value[..bytes]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | b as u64),
    )
}

fn method_of(props: PropIter<'_>) -> EnableMethod {
    let mut method = None;
    let mut release = None;
    for (name, value) in props {
        match name {
            "enable-method" => method = first_string(value),
            // Linux reads it with `of_property_read_u64`: exactly two cells.
            "cpu-release-addr" if value.len() == 8 => {
                let mut be = [0u8; 8];
                be.copy_from_slice(value);
                release = Some(u64::from_be_bytes(be)).filter(|&a| a != 0);
            }
            _ => {}
        }
    }
    match method {
        Some("psci") => EnableMethod::Psci,
        Some("spin-table") => EnableMethod::SpinTable {
            release_addr: release,
        },
        _ => EnableMethod::Other,
    }
}

/// The first string of a string-list property.
fn first_string(value: &[u8]) -> Option<&str> {
    let end = value.iter().position(|&b| b == 0).unwrap_or(value.len());
    core::str::from_utf8(&value[..end]).ok()
}

#[path = "cpus_tests.rs"]
mod tests;

// ── MPIDR affinity decode (#1048) ────────────────────────────────

/// Affinity levels of an MPIDR/`reg` value: Aff0 (core), Aff1
/// (cluster), Aff2, Aff3 — the topology grouping DT enumeration
/// needs to place CPUs, decoded under the same mask node
/// matching uses so non-affinity MPIDR bits never leak in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MpidrAffinity {
    pub aff0: u8,
    pub aff1: u8,
    pub aff2: u8,
    pub aff3: u8,
}

pub fn mpidr_affinity(mpidr: u64) -> MpidrAffinity {
    let masked = mpidr & MPIDR_HWID_MASK;
    MpidrAffinity {
        aff0: masked as u8,
        aff1: (masked >> 8) as u8,
        aff2: (masked >> 16) as u8,
        aff3: (masked >> 32) as u8,
    }
}

impl MpidrAffinity {
    /// Same cluster (Aff3..Aff1 equal): the grouping scheduler
    /// topology and power-domain placement key on.
    pub fn same_cluster(self, other: Self) -> bool {
        self.aff1 == other.aff1 && self.aff2 == other.aff2 && self.aff3 == other.aff3
    }
}

#[cfg(test)]
mod mpidr_affinity_tests {
    use super::*;

    #[test]
    fn affinity_levels_and_cluster() {
        // Aff3=1, Aff2=2, Aff1=3, Aff0=4 plus a non-affinity bit.
        let mpidr = (1u64 << 32) | (2 << 16) | (3 << 8) | 4 | (1 << 30);
        let aff = mpidr_affinity(mpidr);
        assert_eq!(
            aff,
            MpidrAffinity {
                aff0: 4,
                aff1: 3,
                aff2: 2,
                aff3: 1
            }
        );
        let sibling = mpidr_affinity(mpidr + 1);
        assert!(aff.same_cluster(sibling));
        let other_cluster = mpidr_affinity(mpidr + (1 << 8));
        assert!(!aff.same_cluster(other_cluster));
    }
}
