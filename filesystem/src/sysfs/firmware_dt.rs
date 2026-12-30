// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux Devicetree sysfs ABI: drivers/of/kobj.c (__of_attach_node_sysfs,
// __of_add_property_sysfs, safe_name), drivers/of/fdt.c
// (unflatten_dt_nodes, populate_node, populate_properties, of_fdt_raw_init)
// and drivers/of/base.c (of_core_init: the /proc/device-tree symlink).
// Flattened Devicetree layout: Devicetree Specification v0.4 ch. 5.
// Linux kernel credits: see LICENSES.md.

//! `/sys/firmware/devicetree/base`, `/sys/firmware/fdt` and
//! `/proc/device-tree` from the boot Devicetree blob.
//!
//! The struct block is walked once, as Linux unflattens it, and every node
//! becomes a directory and every property a binary file. Property files
//! read the firmware's blob, which the boot path keeps reserved, just as
//! Linux's `struct property::value` points into `initial_boot_params`.
//! `fdt` is created only while the blob matches the CRC the boot handoff
//! took ([`narf_boot::dtb_crc`]).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use super::firmware_acpi::{direct_map_read, intern, PhysRead};
use super::{
    bin_blob_read, get_or_create_child, get_root, kobject_add_sized_bin_attr, BinAttrRead, Kobject,
};
use narf_lib::tcb_arena::TcbArc;

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;
/// `struct fdt_header` of version 17.
const HEADER_LEN: usize = 40;
/// `FDT_MAX_DEPTH` (drivers/of/fdt.c): nodes this deep are not unflattened.
const FDT_MAX_DEPTH: usize = 64;
/// The aarch64 boot path's cap on a firmware blob; it reserves no more.
const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;

/// One property: its value lives at `off..off + len` in the blob.
struct Prop {
    name: String,
    off: usize,
    len: usize,
}

/// One node of the struct block, in pre-order.
struct Node {
    parent: Option<usize>,
    /// The name as the blob spells it ("" for the root, "cpu@0").
    name: String,
    props: Vec<Prop>,
    has_children: bool,
    /// Not unflattened: too deep, unnamed, or below such a node.
    skip: bool,
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// The NUL-terminated string at `at`.
fn cstr(b: &[u8], at: usize) -> Option<&[u8]> {
    let s = b.get(at..)?;
    Some(&s[..s.iter().position(|&c| c == 0)?])
}

fn align4(n: usize) -> Option<usize> {
    Some(n.checked_add(3)? & !3)
}

/// Walk the struct block of a version 16/17 blob into its nodes, root
/// first, each parent before its children (`unflatten_dt_nodes`). A
/// property after a node's first subnode is invisible to libfdt's
/// property iterator and so to Linux; it is dropped here too.
fn parse(blob: &[u8]) -> Option<Vec<Node>> {
    if be32(blob, 0)? != FDT_MAGIC {
        return None;
    }
    let total = be32(blob, 4)? as usize;
    let version = be32(blob, 20)?;
    if total < HEADER_LEN || total > blob.len() || version < 16 || be32(blob, 24)? > 17 {
        return None;
    }
    let blob = &blob[..total];
    let off_struct = be32(blob, 8)? as usize;
    let off_strings = be32(blob, 12)? as usize;
    let strings = blob.get(off_strings..off_strings.checked_add(be32(blob, 32)? as usize)?)?;
    let structs = if version >= 17 {
        blob.get(..off_struct.checked_add(be32(blob, 36)? as usize)?)?
    } else {
        blob
    };
    let mut nodes: Vec<Node> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut pos = off_struct;
    loop {
        let token = be32(structs, pos)?;
        pos += 4;
        match token {
            FDT_BEGIN_NODE => {
                let raw = cstr(structs, pos)?;
                pos = align4(pos + raw.len() + 1)?;
                let parent = stack.last().copied();
                if parent.is_none() && !nodes.is_empty() {
                    return None;
                }
                let name = core::str::from_utf8(raw).ok().map(String::from);
                let skip = match parent {
                    Some(p) => {
                        nodes[p].has_children = true;
                        let base = name.as_deref().map(kbasename);
                        nodes[p].skip
                            || stack.len() >= FDT_MAX_DEPTH - 1
                            || matches!(base, None | Some("" | "." | ".."))
                    }
                    None => name.is_none(),
                };
                nodes.push(Node {
                    parent,
                    name: name.unwrap_or_default(),
                    props: Vec::new(),
                    has_children: false,
                    skip,
                });
                stack.push(nodes.len() - 1);
            }
            FDT_PROP => {
                let len = be32(structs, pos)? as usize;
                let name_off = be32(structs, pos + 4)? as usize;
                let off = pos + 8;
                structs.get(off..off.checked_add(len)?)?;
                pos = align4(off + len)?;
                let node = &mut nodes[*stack.last()?];
                if node.has_children {
                    continue;
                }
                // populate_properties: a property whose name cannot be
                // found is skipped.
                let Some(name) = cstr(strings, name_off).and_then(|n| core::str::from_utf8(n).ok())
                else {
                    continue;
                };
                node.props.push(Prop {
                    name: String::from(name),
                    off,
                    len,
                });
            }
            FDT_END_NODE => {
                stack.pop()?;
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => return None,
        }
    }
    (stack.is_empty() && !nodes.is_empty()).then_some(nodes)
}

/// `kbasename(np->full_name)`.
fn kbasename(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// The `name` property `populate_properties` makes for a node without
/// one: the node name past its last '/' and before its last '@' (one
/// after that '/'), NUL-terminated.
fn synthesized_name(name: &str) -> Vec<u8> {
    let start = name.rfind('/').map_or(0, |i| i + 1);
    let end = name
        .rfind('@')
        .filter(|&i| i >= start)
        .unwrap_or(name.len());
    let mut v = Vec::from(&name.as_bytes()[start..end]);
    v.push(0);
    v
}

/// `safe_name`: `orig`, or `orig#1` .. `orig#16` when the directory
/// already has an entry of that name; `None` once those are taken too
/// (Linux's create then fails).
fn safe_name(dir: &Kobject, orig: &str) -> Option<String> {
    let taken =
        |n: &str| dir.get_child(n).is_some() || dir.has_attr(n) || dir.get_symlink(n).is_some();
    let mut name = String::from(orig);
    for i in 1..=16 {
        if !taken(&name) {
            return Some(name);
        }
        name = format!("{orig}#{i}");
    }
    (!taken(&name)).then_some(name)
}

/// A reader over `len` bytes of the blob at physical `at`
/// (`of_node_property_read`, `sysfs_bin_attr_simple_read`).
fn blob_reader(read: &PhysRead, at: u64, len: usize) -> BinAttrRead {
    let read = read.clone();
    Arc::new(move |offset: usize, buf: &mut [u8]| {
        let n = len.saturating_sub(offset).min(buf.len());
        if n != 0 && read(at + offset as u64, &mut buf[..n]) {
            n
        } else {
            0
        }
    })
}

/// `__of_add_property_sysfs`: 0444 and sized, but a `security-*`
/// property is root-only and shows size 0.
fn add_property(dir: &Kobject, name: &str, read: BinAttrRead, len: usize) {
    let Some(file) = safe_name(dir, name) else {
        return;
    };
    let (mode, size) = if name.starts_with("security-") {
        (0o400, 0)
    } else {
        (0o444, len as u64)
    };
    kobject_add_sized_bin_attr(dir, intern(&file), mode, size, read);
}

/// Build `devicetree/base` (`of_core_init` attaching every node in
/// pre-order) and, when `crc_ok`, `fdt` under `/sys/firmware` for the blob
/// at `base`.
fn publish(nodes: &[Node], base: u64, total: usize, read: &PhysRead, crc_ok: bool) {
    let firmware = get_or_create_child(&get_root(), "firmware");
    firmware.remove_child("devicetree");
    let of = get_or_create_child(&firmware, "devicetree");
    let mut dirs: Vec<Option<TcbArc<Kobject>>> = Vec::with_capacity(nodes.len());
    for node in nodes {
        let parent = match node.parent {
            _ if node.skip => None,
            None => Some((of.clone(), "base")),
            Some(p) => dirs[p].clone().map(|d| (d, kbasename(&node.name))),
        };
        let dir = parent.and_then(|(parent, name)| {
            let name = safe_name(&parent, name)?;
            Some(Kobject::new_child(parent, name))
        });
        if let Some(dir) = &dir {
            for p in &node.props {
                add_property(
                    dir,
                    &p.name,
                    blob_reader(read, base + p.off as u64, p.len),
                    p.len,
                );
            }
            if !node.props.iter().any(|p| p.name == "name") {
                let value = synthesized_name(&node.name);
                let len = value.len();
                add_property(dir, "name", bin_blob_read(value), len);
            }
        }
        dirs.push(dir);
    }
    // of_fdt_raw_init: the whole blob, root-only, only while it still
    // matches the CRC the boot handoff took (`of_fdt_crc32`).
    if !crc_ok {
        use core::fmt::Write;
        let _ = writeln!(
            narf_console::Writer,
            "OF: fdt: not creating '/sys/firmware/fdt': CRC check failed"
        );
        return;
    }
    kobject_add_sized_bin_attr(
        &firmware,
        "fdt",
        0o400,
        total as u64,
        blob_reader(read, base, total),
    );
}

/// Read and walk the blob at `base`; `None` if it is not a usable FDT.
/// Also returns `crc32_be(~0, blob)` of the bytes read.
fn load(base: u64, read: &PhysRead) -> Option<(Vec<Node>, usize, u32)> {
    let mut head = [0u8; HEADER_LEN];
    if !read(base, &mut head) {
        return None;
    }
    let total = be32(&head, 4)? as usize;
    if !(HEADER_LEN..=MAX_DTB_SIZE).contains(&total) {
        return None;
    }
    let mut blob = vec![0u8; total];
    if !read(base, &mut blob) {
        return None;
    }
    let crc = narf_lib::crc32::crc32_be(!0, &blob);
    Some((parse(&blob)?, total, crc))
}

/// Publish the boot Devicetree, if there is one.
pub(super) fn populate() {
    let Some(base) = narf_bus::boot_dtb() else {
        return;
    };
    let read: PhysRead = Arc::new(direct_map_read);
    let Some((nodes, total, crc)) = load(base.raw(), &read) else {
        return;
    };
    let crc_ok = narf_boot::dtb_crc::boot_crc(base.raw(), total) == Some(crc);
    publish(&nodes, base.raw(), total, &read, crc_ok);
    // of_core_init: "Symlink in /proc as required by userspace ABI".
    crate::procfs::register_proc(
        "device-tree",
        Arc::new(crate::procfs::ProcSymlink("/sys/firmware/devicetree/base")),
    );
}

// ── Smoke tests ───────────────────────────────────────────────────────

/// A version 17 blob from `(depth, token)` events, strings deduplicated.
fn build_blob(events: &[(&str, &str, &[u8])]) -> Vec<u8> {
    // ("{", name, _) opens a node, ("}", ..) closes one, ("=", name,
    // value) adds a property.
    let mut structs = Vec::new();
    let mut strings: Vec<u8> = Vec::new();
    let pad = |v: &mut Vec<u8>| v.resize((v.len() + 3) & !3, 0);
    for &(kind, name, value) in events {
        match kind {
            "{" => {
                structs.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
                structs.extend_from_slice(name.as_bytes());
                structs.push(0);
                pad(&mut structs);
            }
            "}" => structs.extend_from_slice(&FDT_END_NODE.to_be_bytes()),
            _ => {
                let off = strings.len() as u32;
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
                structs.extend_from_slice(&FDT_PROP.to_be_bytes());
                structs.extend_from_slice(&(value.len() as u32).to_be_bytes());
                structs.extend_from_slice(&off.to_be_bytes());
                structs.extend_from_slice(value);
                pad(&mut structs);
            }
        }
    }
    structs.extend_from_slice(&FDT_END.to_be_bytes());
    let off_rsv = HEADER_LEN as u32;
    let off_struct = off_rsv + 16;
    let off_strings = off_struct + structs.len() as u32;
    let total = off_strings + strings.len() as u32;
    let mut blob = Vec::new();
    for v in [
        FDT_MAGIC,
        total,
        off_struct,
        off_strings,
        off_rsv,
        17,
        16,
        0,
        strings.len() as u32,
        structs.len() as u32,
    ] {
        blob.extend_from_slice(&v.to_be_bytes());
    }
    blob.extend_from_slice(&[0u8; 16]);
    blob.extend_from_slice(&structs);
    blob.extend_from_slice(&strings);
    blob
}

fn smoke_sysfs_devicetree() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const BASE: u64 = 0x4800_0000;
    let blob = build_blob(&[
        ("{", "", b""),
        ("=", "compatible", b"linux,dummy-virt\0"),
        ("=", "#address-cells", &[0, 0, 0, 2]),
        ("{", "cpus", b""),
        ("{", "cpu@0", b""),
        ("=", "reg", &[0, 0, 0, 0]),
        ("}", "", b""),
        ("=", "late", b"x\0"), // after a subnode: libfdt never sees it
        ("}", "", b""),
        ("{", "chosen", b""),
        ("=", "name", b"chosen\0"),
        ("=", "security-key", b"k\0"),
        ("=", "rng-seed", b"\x01\x02"),
        ("=", "rng-seed", b"\x03"),
        ("}", "", b""),
        ("{", "compatible", b""), // collides with the root's property
        ("}", "", b""),
        ("}", "", b""),
    ]);
    let total = blob.len();
    let read: PhysRead = super::firmware_acpi::fake_memory(vec![(BASE, blob.clone())]);
    let Some((nodes, size, crc)) = load(BASE, &read) else {
        return TestResult::Fail("blob not walked");
    };
    if size != total || nodes.len() != 5 || crc != narf_lib::crc32::crc32_be(!0, &blob) {
        return TestResult::Fail("node walk differs from unflatten_dt_nodes");
    }
    // A blob that no longer matches its boot CRC gets no `fdt` file
    // (of_fdt_raw_init), but its nodes are still published.
    super::__reset_for_test();
    publish(&nodes, BASE, size, &read, false);
    let fw = get_root().get_child("firmware");
    if fw.as_ref().is_some_and(|f| f.has_attr("fdt"))
        || fw
            .and_then(|f| f.get_child("devicetree"))
            .and_then(|d| d.get_child("base"))
            .is_none()
    {
        super::__reset_for_test();
        return TestResult::Fail("a CRC mismatch must drop only /sys/firmware/fdt");
    }
    super::__reset_for_test();
    publish(&nodes, BASE, size, &read, true);
    let firmware = get_root().get_child("firmware");
    let node = |path: &[&str]| {
        let base = firmware
            .as_ref()
            .and_then(|f| f.get_child("devicetree"))
            .and_then(|d| d.get_child("base"));
        path.iter().try_fold(base?, |k, p| k.get_child(p))
    };
    let prop = |path: &[&str], name: &str| {
        let mut buf = [0u8; 64];
        let n = node(path)?.bin_attr_read(name, 0, &mut buf)?;
        Some(Vec::from(&buf[..n]))
    };
    let mode = |path: &[&str], name: &str| node(path).and_then(|k| k.attr_mode(name));
    let size_of = |path: &[&str], name: &str| node(path).and_then(|k| k.bin_attr_size(name));
    let ok = prop(&[], "compatible").as_deref() == Some(b"linux,dummy-virt\0")
        && prop(&[], "name").as_deref() == Some(b"\0")
        && prop(&["cpus", "cpu@0"], "name").as_deref() == Some(b"cpu\0")
        && prop(&["cpus", "cpu@0"], "reg").as_deref() == Some(&[0, 0, 0, 0])
        && size_of(&["cpus", "cpu@0"], "reg") == Some(4)
        && mode(&["cpus", "cpu@0"], "reg") == Some(0o444)
        && prop(&["cpus"], "late").is_none()
        && prop(&["chosen"], "name").as_deref() == Some(b"chosen\0")
        && mode(&["chosen"], "security-key") == Some(0o400)
        && size_of(&["chosen"], "security-key") == Some(0)
        && prop(&["chosen"], "security-key").as_deref() == Some(b"k\0")
        && prop(&["chosen"], "rng-seed#1").as_deref() == Some(b"\x03")
        && node(&["compatible#1"]).is_some()
        && firmware.as_ref().and_then(|f| f.bin_attr_size("fdt")) == Some(total as u64)
        && firmware.as_ref().and_then(|f| f.attr_mode("fdt")) == Some(0o400);
    let mut magic = [0u8; 4];
    let fdt_ok = firmware
        .as_ref()
        .and_then(|f| f.bin_attr_read("fdt", 0, &mut magic))
        == Some(4)
        && u32::from_be_bytes(magic) == FDT_MAGIC;
    super::__reset_for_test();
    if !ok || !fdt_ok {
        return TestResult::Fail("devicetree files differ from drivers/of/kobj.c");
    }
    // A blob whose struct block runs off its end is not published.
    let mut bad = build_blob(&[("{", "", b""), ("}", "", b"")]);
    let n = bad.len();
    bad.truncate(n - 4);
    bad[4..8].copy_from_slice(&((n - 4) as u32).to_be_bytes());
    if parse(&bad).is_some() {
        return TestResult::Fail("a truncated struct block must be rejected");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/firmware-dt", smoke_sysfs_devicetree);

fn smoke_proc_symlink_entry() -> narf_kernel_test::TestResult {
    use crate::procfs::{register_proc, unregister_proc, ProcFs, ProcSymlink};
    use crate::{FileType, FsInstance};
    use narf_kernel_test::TestResult;
    const NAME: &str = "narf-test-link";
    const TARGET: &str = "/sys/firmware/devicetree/base";
    register_proc(NAME, Arc::new(ProcSymlink(TARGET)));
    let root = ProcFs.root();
    let stat = root.lookup(NAME).map(|f| f.stat());
    let listed = root
        .iter()
        .any(|e| &*e.name == NAME && e.file_type == FileType::Symlink);
    let target = match crate::procfs::lookup_registry(&[NAME]) {
        Some(crate::procfs::ProcNodeSnapshot::File(f)) => f.read(),
        _ => Vec::new(),
    };
    unregister_proc(NAME);
    let Some(stat) = stat else {
        return TestResult::Fail("proc_symlink entry not found");
    };
    if stat.mode.file_type != FileType::Symlink
        || stat.mode.perms != 0o777
        || stat.size != TARGET.len() as u64
        || !listed
        || target != TARGET.as_bytes()
    {
        return TestResult::Fail("proc_symlink entry must stat, list and read as a symlink");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/firmware-dt", smoke_proc_symlink_entry);
