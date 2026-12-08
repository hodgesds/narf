// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux Devicetree CPU-node helpers: drivers/of/cpu.c (of_get_cpu_hwid,
// of_get_next_cpu_node, of_get_cpu_state_node), drivers/of/base.c
// (of_parse_phandle, of_find_next_cache_node) and
// arch/arm64/include/asm/cache.h (arch_compact_of_hwid).
// Linux kernel credits: see LICENSES.md.

//! The boot Devicetree's `/cpus/cpu@N` nodes, for the subsystems that
//! project per-CPU firmware facts (cpuidle `idle-states`, cacheinfo
//! `next-level-cache`, arch_topology `capacity-dmips-mhz`).
//!
//! Every walk reads the blob the boot path reserved ([`boot_blob`]); no
//! node is copied. A CPU node is matched to a logical CPU by its MPIDR
//! affinity (`reg`), the way Linux's `of_cpu_device_node_get` matches
//! `cpu_logical_map`.

use alloc::{format, string::String, vec::Vec};

pub use narf_firmware_fdt::{
    compatible_matches, node_status, prop_str, prop_u32, PropIter, Status,
};

/// The aarch64 boot path's cap on a firmware blob; it reserves no more.
const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;

/// `MPIDR_HWID_BITMASK`: Aff3 (bits 39:32) and Aff2..Aff0 (bits 23:0).
const MPIDR_HWID_BITMASK: u64 = 0xff_00ff_ffff;

/// The boot Devicetree blob (`initial_boot_params`), `None` on x86_64 and
/// on a DTB-less boot.
pub fn boot_blob() -> Option<&'static [u8]> {
    let phys = crate::boot_dtb()?;
    // SAFETY: the boot path reserved the firmware DTB in RAM covered by
    // the kernel direct map; `discover` validates the header and bounds
    // the slice by the blob's own `totalsize` (capped here).
    unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }
}

/// Whether a property is present (`of_property_present`).
pub fn has_prop(props: PropIter<'_>, name: &str) -> bool {
    props.into_iter().any(|(n, _)| n == name)
}

/// A property's raw value.
pub fn prop<'a>(props: PropIter<'a>, name: &str) -> Option<&'a [u8]> {
    props.into_iter().find(|(n, _)| *n == name).map(|(_, v)| v)
}

/// Every cell of a phandle-list property (`of_parse_phandle(np, name, i)`
/// for each `i`, with no argument cells).
pub fn phandles(props: PropIter<'_>, name: &str) -> Vec<u32> {
    prop(props, name)
        .map(|v| {
            v.chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect()
        })
        .unwrap_or_default()
}

/// `of_find_next_cache_node`: the `l2-cache` phandle, else the
/// `next-level-cache` one.
pub fn next_cache(props: PropIter<'_>) -> Option<u32> {
    phandles(props, "l2-cache")
        .first()
        .copied()
        .or_else(|| phandles(props, "next-level-cache").first().copied())
}

/// The node name without its unit address (`struct device_node::name`).
pub fn base_name(segment: &str) -> &str {
    segment.split('@').next().unwrap_or(segment)
}

/// Run `f` on the node whose `phandle` is `phandle`: its full name (the
/// last path segment, unit address included) and its properties.
pub fn with_phandle<R>(
    blob: &[u8],
    phandle: u32,
    f: impl FnOnce(&str, PropIter<'_>) -> R,
) -> Option<R> {
    let mut f = Some(f);
    let mut out = None;
    narf_firmware_fdt::for_phandle(blob, phandle, |path, props, _| {
        if let Some(f) = f.take() {
            out = Some(f(path.last_segment(), props));
        }
    });
    out
}

/// One `/cpus` child that is a CPU (`of_get_next_cpu_node`).
#[derive(Clone, Copy, Debug)]
pub struct DtCpu<'a> {
    /// `of_get_cpu_hwid(np, 0)`: the first `reg` entry.
    /// `u64::MAX` (Linux's `~0ULL`) when `reg` is missing or short.
    pub hwid: u64,
    /// The node's full name (`cpu@100`).
    pub name: &'a str,
    pub props: PropIter<'a>,
}

impl DtCpu<'_> {
    /// The MPIDR affinity in `narf_arch::aarch64::cpu::mpidr_aff` packing,
    /// for matching a logical CPU (`arch_match_cpu_phys_id` compares
    /// against `MPIDR & MPIDR_HWID_BITMASK`); `None` for a hwid with bits
    /// outside that mask, which no CPU's MPIDR can equal.
    pub fn aff(&self) -> Option<u32> {
        if self.hwid & !MPIDR_HWID_BITMASK != 0 {
            return None;
        }
        compact_hwid(self.hwid)
    }
}

/// arm64 `arch_compact_of_hwid`: Aff3 moves to bits 31:24 next to
/// Aff2..Aff0. `None` when bits 63:40 are set (Linux returns the value
/// unchanged so the caller gives up on 32-bit cache ids).
pub fn compact_hwid(hwid: u64) -> Option<u32> {
    if hwid >> 40 != 0 {
        return None;
    }
    Some((((hwid >> 32) & 0xff) << 24 | (hwid & 0xff_ffff)) as u32)
}

/// Each CPU node under `/cpus` in blob order: nodes named `cpu` or with
/// `device_type = "cpu"`, skipping `status = "fail*"` ones
/// (`for_each_of_cpu_node`). The hwid reads `reg` with `/cpus`'s
/// `#address-cells`.
pub fn for_each_cpu(blob: &[u8], mut f: impl FnMut(DtCpu<'_>)) {
    narf_firmware_fdt::walk_with_cells(blob, |path, props, cells| {
        if path.depth() != 2 || path.segment(0) != Some("cpus") {
            return;
        }
        let name = path.last_segment();
        if base_name(name) != "cpu" && prop_str(props, "device_type") != Some("cpu") {
            return;
        }
        if prop_str(props, "status").is_some_and(|s| s == "fail" || s.starts_with("fail-")) {
            return;
        }
        let cells = cells.address as usize;
        let hwid = match prop(props, "reg") {
            Some(reg) if (1..=2).contains(&cells) && reg.len() >= cells * 4 => {
                reg[..cells * 4].chunks_exact(4).fold(0u64, |acc, c| {
                    (acc << 32) | u64::from(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                })
            }
            _ => u64::MAX,
        };
        f(DtCpu { hwid, name, props });
    });
}

/// `of_cpu_device_node_get` for the CPU whose packed MPIDR affinity is
/// `aff`: `f` runs on its node.
pub fn with_cpu<R>(blob: &[u8], aff: u32, f: impl FnOnce(DtCpu<'_>) -> R) -> Option<R> {
    let mut f = Some(f);
    let mut out = None;
    for_each_cpu(blob, |cpu| {
        if cpu.aff() == Some(aff) {
            if let Some(f) = f.take() {
                out = Some(f(cpu));
            }
        }
    });
    out
}

/// `of_device_is_available`: no `status`, or `"okay"` / `"ok"`.
pub fn available(props: PropIter<'_>) -> bool {
    matches!(prop_str(props, "status"), None | Some("okay") | Some("ok"))
}

// ── cpu-map (Documentation/devicetree/bindings/cpu/cpu-topology.yaml) ──

/// A malformed `cpu-map` (`parse_socket` returned an error).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuMapError;

/// The `/cpus/cpu-map` subtree: each node's path below `cpu-map` and its
/// `cpu` phandle.
struct CpuMap {
    nodes: Vec<(String, Option<u32>)>,
}

impl CpuMap {
    fn read(blob: &[u8]) -> Option<Self> {
        let mut nodes = Vec::new();
        let mut found = false;
        narf_firmware_fdt::walk_nodes(blob, |path, props| {
            if path.segment(0) != Some("cpus") || path.segment(1) != Some("cpu-map") {
                return;
            }
            found = true;
            let rel: Vec<&str> = (2..path.depth() as usize)
                .filter_map(|i| path.segment(i))
                .collect();
            nodes.push((rel.join("/"), phandles(props, "cpu").first().copied()));
        });
        found.then_some(Self { nodes })
    }

    fn child(&self, parent: &str, name: &str) -> Option<String> {
        let path = if parent.is_empty() {
            String::from(name)
        } else {
            format!("{parent}/{name}")
        };
        self.nodes.iter().any(|(p, _)| *p == path).then_some(path)
    }

    fn cpu(&self, path: &str) -> Option<u32> {
        self.nodes
            .iter()
            .find(|(p, _)| p == path)
            .and_then(|(_, c)| *c)
    }
}

/// `get_cpu_for_node`'s three outcomes.
enum MapCpu {
    /// No `cpu` phandle, or it names no node (`-1`).
    Missing,
    /// A node no logical CPU matches (`-ENODEV`).
    NotPossible,
    Cpu,
}

struct MapWalk<'a, 'b> {
    blob: &'a [u8],
    map: CpuMap,
    logical: &'b dyn Fn(&DtCpu<'_>) -> Option<u32>,
    visit: &'b mut dyn FnMut(u32, &DtCpu<'_>),
}

impl MapWalk<'_, '_> {
    /// `get_cpu_for_node`: resolve the `cpu` phandle and, for a possible
    /// CPU, run the visitor (`topology_parse_cpu_capacity`).
    fn cpu_for_node(&mut self, path: &str) -> MapCpu {
        let Some(ph) = self.map.cpu(path) else {
            return MapCpu::Missing;
        };
        let mut hit = None;
        for_each_cpu(self.blob, |cpu| {
            if hit.is_none() && narf_firmware_fdt::prop_phandle(cpu.props) == Some(ph) {
                hit = Some((self.logical)(&cpu).map(|l| {
                    (self.visit)(l, &cpu);
                }));
            }
        });
        match hit {
            Some(Some(())) => MapCpu::Cpu,
            Some(None) => MapCpu::NotPossible,
            None if with_phandle(self.blob, ph, |_, _| ()).is_some() => MapCpu::NotPossible,
            None => MapCpu::Missing,
        }
    }

    /// `parse_core`.
    fn core(&mut self, core: &str) -> Result<(), CpuMapError> {
        let mut leaf = true;
        let mut i = 0;
        while let Some(thread) = self.map.child(core, &format!("thread{i}")) {
            leaf = false;
            if let MapCpu::Missing = self.cpu_for_node(&thread) {
                return Err(CpuMapError);
            }
            i += 1;
        }
        match self.cpu_for_node(core) {
            MapCpu::Cpu if !leaf => Err(CpuMapError),
            MapCpu::Missing if leaf => Err(CpuMapError),
            _ => Ok(()),
        }
    }

    /// `parse_cluster`.
    fn cluster(&mut self, cluster: &str, depth: u32) -> Result<(), CpuMapError> {
        let mut leaf = true;
        let mut i = 0;
        while let Some(child) = self.map.child(cluster, &format!("cluster{i}")) {
            leaf = false;
            self.cluster(&child, depth + 1)?;
            i += 1;
        }
        let mut i = 0;
        while let Some(core) = self.map.child(cluster, &format!("core{i}")) {
            if depth == 0 || !leaf {
                return Err(CpuMapError);
            }
            self.core(&core)?;
            i += 1;
        }
        Ok(())
    }

    /// `parse_socket` on the `cpu-map` node.
    fn socket(&mut self) -> Result<(), CpuMapError> {
        let mut i = 0;
        while let Some(socket) = self.map.child("", &format!("socket{i}")) {
            self.cluster(&socket, 0)?;
            i += 1;
        }
        if i == 0 {
            self.cluster("", 0)?;
        }
        Ok(())
    }
}

/// Walk `/cpus/cpu-map` in Linux `parse_dt_topology` order, calling
/// `visit(logical, node)` for every core or thread whose `cpu` phandle
/// names a CPU node `logical` maps to a logical CPU. `None` without a
/// `cpu-map`.
pub fn walk_cpu_map(
    blob: &[u8],
    logical: &dyn Fn(&DtCpu<'_>) -> Option<u32>,
    visit: &mut dyn FnMut(u32, &DtCpu<'_>),
) -> Option<Result<(), CpuMapError>> {
    let map = CpuMap::read(blob)?;
    let mut walk = MapWalk {
        blob,
        map,
        logical,
        visit,
    };
    Some(walk.socket())
}

// ── test blobs ──────────────────────────────────────────────────────

/// A minimal flattened-Devicetree (v17) writer for fixtures: nodes and
/// properties in order, then [`FdtBuilder::finish`].
#[derive(Debug, Default)]
pub struct FdtBuilder {
    structs: Vec<u8>,
    strings: Vec<u8>,
}

impl FdtBuilder {
    const BEGIN_NODE: u32 = 1;
    const END_NODE: u32 = 2;
    const PROP: u32 = 3;
    const END: u32 = 9;

    /// A blob whose root node is open.
    pub fn new() -> Self {
        let mut b = Self::default();
        b.begin("");
        b
    }

    fn word(&mut self, v: u32) {
        self.structs.extend_from_slice(&v.to_be_bytes());
    }

    fn pad(&mut self) {
        while self.structs.len() % 4 != 0 {
            self.structs.push(0);
        }
    }

    /// Open a child node.
    pub fn begin(&mut self, name: &str) -> &mut Self {
        self.word(Self::BEGIN_NODE);
        self.structs.extend_from_slice(name.as_bytes());
        self.structs.push(0);
        self.pad();
        self
    }

    /// Close the innermost open node.
    pub fn end(&mut self) -> &mut Self {
        self.word(Self::END_NODE);
        self
    }

    /// A raw property.
    pub fn prop(&mut self, name: &str, value: &[u8]) -> &mut Self {
        let nameoff = match self
            .strings
            .windows(name.len() + 1)
            .position(|w| &w[..name.len()] == name.as_bytes() && w[name.len()] == 0)
        {
            Some(off) => off,
            None => {
                let off = self.strings.len();
                self.strings.extend_from_slice(name.as_bytes());
                self.strings.push(0);
                off
            }
        };
        self.word(Self::PROP);
        self.word(value.len() as u32);
        self.word(nameoff as u32);
        self.structs.extend_from_slice(value);
        self.pad();
        self
    }

    /// A property of 32-bit cells.
    pub fn cells(&mut self, name: &str, cells: &[u32]) -> &mut Self {
        let bytes: Vec<u8> = cells.iter().flat_map(|c| c.to_be_bytes()).collect();
        self.prop(name, &bytes)
    }

    /// A NUL-terminated string property.
    pub fn string(&mut self, name: &str, value: &str) -> &mut Self {
        let mut bytes = Vec::from(value.as_bytes());
        bytes.push(0);
        self.prop(name, &bytes)
    }

    /// Close the root node and lay out the blob: header, an empty
    /// memory-reserve map, the struct block, the strings block.
    pub fn finish(mut self) -> Vec<u8> {
        self.end();
        self.word(Self::END);
        let header = 40usize;
        let rsvmap = header;
        let structs = rsvmap + 16;
        let strings = structs + self.structs.len();
        let total = strings + self.strings.len();
        let mut blob = Vec::with_capacity(total);
        for v in [
            0xd00d_feed,
            total as u32,
            structs as u32,
            strings as u32,
            rsvmap as u32,
            17,
            16,
            0,
            self.strings.len() as u32,
            self.structs.len() as u32,
        ] {
            blob.extend_from_slice(&u32::to_be_bytes(v));
        }
        blob.extend_from_slice(&[0u8; 16]);
        blob.extend_from_slice(&self.structs);
        blob.extend_from_slice(&self.strings);
        blob
    }
}

fn smoke_of_cpu_nodes_and_phandles() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mut b = FdtBuilder::new();
    b.begin("cpus")
        .cells("#address-cells", &[2])
        .cells("#size-cells", &[0]);
    b.begin("cpu@0")
        .string("device_type", "cpu")
        .cells("reg", &[0, 0])
        .cells("next-level-cache", &[7])
        .end();
    b.begin("cpu@10100")
        .string("device_type", "cpu")
        .cells("reg", &[0x1, 0x10100])
        .end();
    b.begin("cpu@2")
        .string("device_type", "cpu")
        .string("status", "fail")
        .cells("reg", &[0, 2])
        .end();
    b.begin("cpu@3").string("device_type", "cpu").end();
    b.begin("l2-cache0").cells("phandle", &[7]).end();
    b.end();
    let blob = b.finish();
    let mut seen = Vec::new();
    for_each_cpu(&blob, |cpu| seen.push((cpu.hwid, cpu.aff())));
    if seen
        != [
            (0, Some(0)),
            (0x1_0001_0100, Some(0x0101_0100)),
            (u64::MAX, None),
        ]
    {
        return TestResult::Fail("CPU nodes, hwids or Aff3 compaction differ from of_get_cpu_hwid");
    }
    let next = with_cpu(&blob, 0, |cpu| next_cache(cpu.props)).flatten();
    if next != Some(7)
        || with_phandle(&blob, 7, |name, _| base_name(name) == "l2-cache0") != Some(true)
        || compact_hwid(1 << 40).is_some()
        || compact_hwid(1 << 24) != Some(0)
    {
        return TestResult::Fail("next-level-cache or phandle lookup failed");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("bus/of_cpu", smoke_of_cpu_nodes_and_phandles);
