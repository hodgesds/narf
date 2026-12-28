// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/mm/hugepages/hugepages-<size>kB/` (`mm/hugetlb_sysfs.c`
//! `hstate_attrs` and `hstate_demote_attrs`) over `narf_memory::hugetlb`'s
//! pools: `nr_hugepages`, `nr_hugepages_mempolicy`, `nr_overcommit_hugepages`
//! (0644), `free_hugepages`, `resv_hugepages`, `surplus_hugepages` (0444),
//! and for a size that demotes, `demote_size` (0644) and `demote` (0200).

use alloc::format;
use alloc::string::String;

use narf_memory::hugepage::HugeSize;
use narf_memory::hugetlb::{self, HugeTlbError};

use super::{get_or_create_child, kobject_add_attr, kobject_add_writable_attr, Kobject};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

fn errno(e: HugeTlbError) -> FsError {
    match e {
        HugeTlbError::Invalid => FsError::InvalidData,
        HugeTlbError::NoMemory => FsError::OutOfMemory,
        HugeTlbError::Busy => FsError::Busy,
    }
}

/// `hstate->name`: `hugepages-%lukB`.
pub(crate) fn hstate_name(size: HugeSize) -> String {
    format!("hugepages-{}kB", size.bytes() / 1024)
}

/// `nr_hugepages_store_common`: `kstrtoul(buf, 10, ..)`, then
/// `__nr_hugepages_store_common` on every node with memory, or on the
/// writer's memory-policy nodes for `nr_hugepages_mempolicy`.
fn store_nr(size: HugeSize, obey_mempolicy: bool, buf: &[u8]) -> Result<(), FsError> {
    let count = super::kstrtoull10(buf)?;
    let nodes = if obey_mempolicy {
        hugetlb::mempolicy_nodes()
    } else {
        hugetlb::memory_nodes()
    };
    hugetlb::set_max_huge_pages(size, count, None, nodes).map_err(errno)
}

/// Add one hstate's attributes to `dir`.
fn add_hstate_attrs(dir: &TcbArc<Kobject>, size: HugeSize) {
    // `nr_hugepages_show_common`: `"%lu\n"` of `nr_huge_pages`.
    kobject_add_writable_attr(
        dir,
        "nr_hugepages",
        move || format!("{}\n", hugetlb::hstate_stats(size).nr),
        move |buf| store_nr(size, false, buf),
    );
    // CONFIG_NUMA: the same count, resized under the writer's mempolicy.
    kobject_add_writable_attr(
        dir,
        "nr_hugepages_mempolicy",
        move || format!("{}\n", hugetlb::hstate_stats(size).nr),
        move |buf| store_nr(size, true, buf),
    );
    // `nr_overcommit_hugepages_store`: `kstrtoul(buf, 10, ..)`.
    kobject_add_writable_attr(
        dir,
        "nr_overcommit_hugepages",
        move || format!("{}\n", hugetlb::hstate_stats(size).overcommit),
        move |buf| {
            let v = super::kstrtoull10(buf)?;
            hugetlb::set_nr_overcommit(size, v).map_err(errno)
        },
    );
    kobject_add_attr(dir, "free_hugepages", move || {
        format!("{}\n", hugetlb::hstate_stats(size).free)
    });
    kobject_add_attr(dir, "resv_hugepages", move || {
        format!("{}\n", hugetlb::hstate_stats(size).resv)
    });
    kobject_add_attr(dir, "surplus_hugepages", move || {
        format!("{}\n", hugetlb::hstate_stats(size).surplus)
    });
    if hugetlb::demote_size(size).is_some() {
        // `demote_size_show`: `"%lukB\n"`.
        kobject_add_writable_attr(
            dir,
            "demote_size",
            move || {
                let kb = hugetlb::demote_size(size).map_or(0, |d| d.bytes() / 1024);
                format!("{}kB\n", kb)
            },
            move |buf| {
                let (bytes, _) = hugetlb::memparse(buf);
                hugetlb::set_demote_size(size, bytes).map_err(errno)
            },
        );
        // `demote_store`: write-only, `kstrtoul(buf, 10, ..)`.
        kobject_add_writable_attr(dir, "demote", String::new, move |buf| {
            let n = super::kstrtoull10(buf)?;
            hugetlb::demote(size, n, None).map(|_| ()).map_err(errno)
        });
        dir.modes.lock().insert("demote", 0o200);
    }
}

/// `hugetlb_sysfs_init`: `/sys/kernel/mm/hugepages/` and one directory per
/// hstate.
pub(super) fn populate(mm: &TcbArc<Kobject>) {
    let hugepages = get_or_create_child(mm, "hugepages");
    for size in hugetlb::hstates() {
        let dir = get_or_create_child(&hugepages, &hstate_name(size));
        add_hstate_attrs(&dir, size);
    }
}

/// `hugetlb_register_node`: `nodeN/hugepages/hugepages-<size>kB/` with
/// `per_node_hstate_attrs` (`nr_hugepages`, `free_hugepages`,
/// `surplus_hugepages`) and the demote pair, all over that node's split.
pub(super) fn populate_node(node_kobj: &TcbArc<Kobject>, node: u32) {
    let nid = node as usize;
    let hugepages = get_or_create_child(node_kobj, "hugepages");
    for size in hugetlb::hstates() {
        let dir = get_or_create_child(&hugepages, &hstate_name(size));
        kobject_add_writable_attr(
            &dir,
            "nr_hugepages",
            move || format!("{}\n", hugetlb::hstate_node_stats(size, nid).nr),
            move |buf| {
                let count = super::kstrtoull10(buf)?;
                hugetlb::set_max_huge_pages(size, count, Some(nid), 1u64 << nid).map_err(errno)
            },
        );
        kobject_add_attr(&dir, "free_hugepages", move || {
            format!("{}\n", hugetlb::hstate_node_stats(size, nid).free)
        });
        kobject_add_attr(&dir, "surplus_hugepages", move || {
            format!("{}\n", hugetlb::hstate_node_stats(size, nid).surplus)
        });
        if hugetlb::demote_size(size).is_some() {
            kobject_add_writable_attr(
                &dir,
                "demote_size",
                move || {
                    let kb = hugetlb::demote_size(size).map_or(0, |d| d.bytes() / 1024);
                    format!("{}kB\n", kb)
                },
                move |buf| {
                    let (bytes, _) = hugetlb::memparse(buf);
                    hugetlb::set_demote_size(size, bytes).map_err(errno)
                },
            );
            kobject_add_writable_attr(&dir, "demote", String::new, move |buf| {
                let n = super::kstrtoull10(buf)?;
                hugetlb::demote(size, n, Some(nid))
                    .map(|_| ())
                    .map_err(errno)
            });
            dir.modes.lock().insert("demote", 0o200);
        }
    }
}

// ── smokes ────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// The mode `stat` reports for attribute `name` of `dir`: the declared
/// override, else 0644/0444 by writability. `Kobject::attr_mode` alone
/// holds only the overrides.
fn vfs_mode(dir: &TcbArc<Kobject>, name: &str) -> Option<u16> {
    use crate::DirOps;
    let file = super::SysKobjDir { kobj: dir.clone() }.lookup(name)?;
    Some(file.stat().mode.perms)
}

/// The 2 MiB hstate directory carries `hstate_attrs` with `"%lu\n"` values
/// that track the pool, and an `nr_hugepages` write resizes it.
fn smoke_sysfs_hugepages_2m_attrs() -> TestResult {
    super::__reset_for_test();
    super::populate_kernel_dir();
    let root = super::sysfs_root();
    let Some(dir) = root
        .get_child("kernel")
        .and_then(|k| k.get_child("mm"))
        .and_then(|m| m.get_child("hugepages"))
        .and_then(|h| h.get_child("hugepages-2048kB"))
    else {
        return TestResult::Fail("kernel/mm/hugepages/hugepages-2048kB missing");
    };
    let read = |name: &str| -> Option<u64> {
        let s = dir.attr_show(name)?;
        let body = s.strip_suffix('\n')?;
        body.parse().ok()
    };
    for name in [
        "nr_hugepages",
        "nr_hugepages_mempolicy",
        "nr_overcommit_hugepages",
        "free_hugepages",
        "resv_hugepages",
        "surplus_hugepages",
    ] {
        if read(name).is_none() {
            return TestResult::Fail("an hstate attribute is missing or not \"%lu\\n\"");
        }
    }
    // `hstate_attrs`: the three counts 0644 (`HSTATE_ATTR`), the rest 0444.
    for (name, mode) in [
        ("nr_hugepages", 0o644),
        ("nr_hugepages_mempolicy", 0o644),
        ("nr_overcommit_hugepages", 0o644),
        ("free_hugepages", 0o444),
        ("resv_hugepages", 0o444),
        ("surplus_hugepages", 0o444),
    ] {
        if vfs_mode(&dir, name) != Some(mode) {
            return TestResult::Fail("hstate attribute modes differ from Linux");
        }
    }
    // 2 MiB has no smaller hstate to demote into.
    if dir.attr_show("demote").is_some() {
        return TestResult::Fail("hugepages-2048kB must not carry demote");
    }
    let stats = hugetlb::hstate_stats(HugeSize::M2);
    if read("nr_hugepages") != Some(stats.nr as u64)
        || read("free_hugepages") != Some(stats.free as u64)
    {
        return TestResult::Fail("nr/free_hugepages do not match the pool");
    }
    if dir.attr_store("nr_hugepages", b"x\n") != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("a non-numeric nr_hugepages write was accepted");
    }
    let base = (stats.nr - stats.surplus) as u64;
    let grow = format!("{}\n", base + 1);
    if dir.attr_store("nr_hugepages", grow.as_bytes()) != Some(Ok(())) {
        return TestResult::Fail("an nr_hugepages write was refused");
    }
    let grown = read("nr_hugepages");
    let back = format!("{}\n", base);
    let _ = dir.attr_store("nr_hugepages", back.as_bytes());
    match grown {
        Some(n) if n == stats.nr as u64 + 1 => {}
        Some(n) if n == stats.nr as u64 => return TestResult::Skip("no free 2 MiB buddy block"),
        _ => return TestResult::Fail("nr_hugepages did not follow the write"),
    }
    if read("nr_hugepages") != Some(stats.nr as u64) {
        return TestResult::Fail("writing the old count did not shrink the pool back");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/hugetlb", smoke_sysfs_hugepages_2m_attrs);

/// A 1 GiB hstate (when the CPU has one) carries `demote_size` ("2048kB\n")
/// and a write-only `demote`.
fn smoke_sysfs_hugepages_1g_demote_attrs() -> TestResult {
    if !hugetlb::hstate_present(HugeSize::G1) {
        return TestResult::Skip("no 1 GiB hstate on this CPU");
    }
    super::__reset_for_test();
    super::populate_kernel_dir();
    let Some(dir) = super::sysfs_root()
        .get_child("kernel")
        .and_then(|k| k.get_child("mm"))
        .and_then(|m| m.get_child("hugepages"))
        .and_then(|h| h.get_child("hugepages-1048576kB"))
    else {
        return TestResult::Fail("hugepages-1048576kB missing");
    };
    if dir.attr_show("demote_size").as_deref() != Some("2048kB\n") {
        return TestResult::Fail("demote_size is not \"2048kB\\n\"");
    }
    if vfs_mode(&dir, "demote") != Some(0o200) || vfs_mode(&dir, "demote_size") != Some(0o644) {
        return TestResult::Fail("demote is not 0200 or demote_size not 0644");
    }
    // Only a smaller present hstate is a valid demote size.
    if dir.attr_store("demote_size", b"1G\n") != Some(Err(FsError::InvalidData)) {
        return TestResult::Fail("demote_size accepted the hstate's own size");
    }
    if dir.attr_store("demote_size", b"2M\n") != Some(Ok(())) {
        return TestResult::Fail("demote_size refused 2M");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/hugetlb", smoke_sysfs_hugepages_1g_demote_attrs);

/// `/proc/meminfo` carries `hugetlb_report_meminfo`'s lines in Linux's
/// layout, matching the default pool.
fn smoke_meminfo_hugetlb_lines() -> TestResult {
    let text = crate::procfs::gen_meminfo();
    let s = hugetlb::hstate_stats(HugeSize::M2);
    let want = format!(
        "HugePages_Total:   {:>5}\nHugePages_Free:    {:>5}\nHugePages_Rsvd:    {:>5}\nHugePages_Surp:    {:>5}\nHugepagesize:       2048 kB\n",
        s.nr, s.free, s.resv, s.surplus
    );
    if !text.contains(&want) {
        return TestResult::Fail("meminfo HugePages_* block differs from the pool");
    }
    let total = format!(
        "Hugetlb:        {:>8} kB\n",
        hugetlb::hugetlb_total_bytes() / 1024
    );
    if !text.contains(&total) {
        return TestResult::Fail("meminfo Hugetlb line missing");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/hugetlb", smoke_meminfo_hugetlb_lines);
