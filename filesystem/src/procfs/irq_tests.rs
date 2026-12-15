// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/irq` smokes (group `filesystem/procfs/irq`). Expected strings come
//! from Linux `bitmap_string` / `bitmap_list_string` and `kernel/irq/proc.c`.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn read(path: &[&str]) -> Option<String> {
    use super::super::{lookup_registry, ProcNodeSnapshot};
    match lookup_registry(path) {
        Some(ProcNodeSnapshot::File(f)) => String::from_utf8(f.read()).ok(),
        _ => None,
    }
}

fn file(path: &[&str]) -> Option<Arc<dyn ProcFile>> {
    use super::super::{lookup_registry, ProcNodeSnapshot};
    match lookup_registry(path) {
        Some(ProcNodeSnapshot::File(f)) => Some(f),
        _ => None,
    }
}

/// `%*pb` / `%*pbl` formatting and `bitmap_parse` / `bitmap_parselist`.
fn smoke_procfs_irq_cpumask_format_and_parse() -> TestResult {
    let m = CpuMask::from_u64;
    let max = NR_CPUMASK_BITS;
    let hex = [
        (0xfu64, 4u32, "f"),
        (0x1, 4, "1"),
        (0x0, 4, "0"),
        (0x5, 8, "05"),
        (0xff, 8, "ff"),
        (0x1_0000_0001, 33, "1,00000001"),
        (0x3, 40, "00,00000003"),
        (u64::MAX, 64, "ffffffff,ffffffff"),
    ];
    for (mask, bits, want) in hex {
        if cpumask_hex(&m(mask), bits) != want {
            return TestResult::Fail("cpumask_hex differs from bitmap_string");
        }
    }
    // The full width: every chunk printed, the top CPU in the first.
    let full = format!("80000000{}", ",00000000".repeat(max as usize / 32 - 1));
    if cpumask_hex(&CpuMask::single(max as usize - 1), max) != full {
        return TestResult::Fail("cpumask_hex lost the top chunk");
    }
    let list = [
        (0b1111u64, 4u32, "0-3"),
        (0b1011, 4, "0-1,3"),
        (0, 4, ""),
        (0b10101, 8, "0,2,4"),
        (u64::MAX, 2, "0-1"),
    ];
    for (mask, bits, want) in list {
        if cpumask_list(&m(mask), bits) != want {
            return TestResult::Fail("cpumask_list differs from bitmap_list_string");
        }
    }
    // bitmap_parse with nr_cpumask_bits = NR_CPUS: `max / 32` chunks at
    // most, even when the extra chunk is zero.
    let chunks = max as usize / 32;
    let one_over = format!("1{}", ",00000000".repeat(chunks));
    let zero_over = format!("0{},00000001", ",00000000".repeat(chunks - 1));
    let parse: [(&[u8], Result<CpuMask, MaskParseError>); 9] = [
        (b"f\n", Ok(m(0xf))),
        (b"00000001,00000002", Ok(m(0x1_0000_0002))),
        (b" 3 ", Ok(m(3))),
        (b"", Ok(CpuMask::EMPTY)),
        (b"xyz", Err(MaskParseError::Invalid)),
        (one_over.as_bytes(), Err(MaskParseError::Overflow)),
        (zero_over.as_bytes(), Err(MaskParseError::Overflow)),
        (b"123456789", Err(MaskParseError::Overflow)),
        (b"1 2", Ok(m(0x1_0000_0002))),
    ];
    for (buf, want) in parse {
        if bitmap_parse(buf) != want {
            return TestResult::Fail("bitmap_parse differs from Linux");
        }
    }
    // The last chunk lands in the last mask word.
    let top = format!("80000000{}", ",00000000".repeat(chunks - 1));
    if bitmap_parse(top.as_bytes()) != Ok(CpuMask::single(max as usize - 1)) {
        return TestResult::Fail("bitmap_parse lost the top chunk");
    }
    let past = format!("{max}");
    let every_32nd: CpuMask = (0..max as usize).step_by(32).collect();
    let parselist: [(&[u8], Result<CpuMask, MaskParseError>); 10] = [
        (b"0\n", Ok(m(1))),
        (b"0-3,5", Ok(m(0b10_1111))),
        (b"0-7:2/4", Ok(m(0b0011_0011))),
        (b"N", Ok(CpuMask::single(max as usize - 1))),
        (b"3-1", Err(MaskParseError::Invalid)),
        (past.as_bytes(), Err(MaskParseError::Range)),
        (b",0,,1 ", Ok(m(0b11))),
        (b"0-3:5/4", Err(MaskParseError::Invalid)),
        (b"all:1/32", Ok(every_32nd)),
        (b"1x", Err(MaskParseError::Invalid)),
    ];
    for (buf, want) in parselist {
        if bitmap_parselist(buf) != want {
            return TestResult::Fail("bitmap_parselist differs from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/irq",
    smoke_procfs_irq_cpumask_format_and_parse
);

/// `register_irq_proc` / `unregister_irq_proc` follow the descriptor, and
/// `write_irq_affinity` moves a vector through its chip: `-EPERM` without
/// one, `-EINVAL` for a mask with no online CPU.
fn smoke_procfs_irq_directory_follows_the_vector() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static MOVED_TO: AtomicUsize = AtomicUsize::new(usize::MAX);
    fn chip(_: u64, _: u8, cpu: usize) -> bool {
        MOVED_TO.store(cpu, Ordering::Release);
        true
    }
    init();
    // A CPU index that is never online here.
    let Some(off) = (1..narf_lib::percpu::MAX_CPUS)
        .rev()
        .find(|&c| !narf_lib::smp::ever_online_bitmap().contains(c))
    else {
        return TestResult::Skip("every CPU index has been online");
    };
    let Ok(v) = narf_interrupts::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let name = format!("{v}");
    let p = |f: &'static str| [String::from("irq"), name.clone(), String::from(f)];
    let get = |f: &'static str| {
        let parts = p(f);
        let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
        read(&refs)
    };
    let open = |f: &'static str| {
        let parts = p(f);
        let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
        file(&refs)
    };
    let n = nr_cpu_ids();
    let r = (|| {
        let default = affinity::irq_default_affinity();
        if get("smp_affinity") != Some(format!("{}\n", cpumask_hex(&default, n))) {
            return Err("a new descriptor shows irq_default_affinity");
        }
        // irq_node_proc_show: NUMA_NO_NODE prints -1.
        if get("affinity_hint") != Some(format!("{}\n", cpumask_hex(&CpuMask::EMPTY, n)))
            || get("effective_affinity_list").as_deref() != Some("\n")
            || get("node").as_deref() != Some("-1\n")
            || get("spurious").as_deref() != Some("count 0\nunhandled 0\nlast_unhandled 0 ms\n")
        {
            return Err("affinity_hint / effective / node / spurious differ from Linux");
        }
        let aff = open("smp_affinity_list").ok_or("smp_affinity_list missing")?;
        if aff.perms() != 0o444 || aff.write(b"0\n") != Err(FsError::OperationNotPermitted) {
            return Err("a vector without a chip is read-only (-EPERM)");
        }
        affinity::set_retarget(
            v,
            affinity::Retarget {
                kind: "test",
                retarget: chip,
                cookie: 0,
            },
            off,
        );
        if aff.perms() != 0o644 {
            return Err("a movable vector's smp_affinity_list is 0644");
        }
        if aff.write(format!("{off}\n").as_bytes()) != Err(FsError::InvalidData) {
            return Err("a mask with no online CPU is -EINVAL");
        }
        MOVED_TO.store(usize::MAX, Ordering::Release);
        if aff.write(b"0\n") != Ok(2) || MOVED_TO.load(Ordering::Acquire) != 0 {
            return Err("write_irq_affinity must call irq_set_affinity");
        }
        if get("smp_affinity_list").as_deref() != Some("0\n")
            || get("smp_affinity") != Some(format!("{}\n", cpumask_hex(&CpuMask::single(0), n)))
            || get("effective_affinity_list").as_deref() != Some("0\n")
        {
            return Err("smp_affinity / effective_affinity must show the move");
        }
        let hex = open("smp_affinity").ok_or("smp_affinity missing")?;
        if hex.write(b"zz") != Err(FsError::InvalidData) {
            return Err("a bad hex mask is -EINVAL");
        }
        Ok(())
    })();
    let _ = narf_interrupts::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if get("smp_affinity").is_some() {
        return TestResult::Fail("unregister_irq_proc must remove the directory");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/irq",
    smoke_procfs_irq_directory_follows_the_vector
);

/// `default_affinity_write`: a mask without an online CPU is `-EINVAL`; a
/// valid one is what the next descriptor starts with.
fn smoke_procfs_irq_default_smp_affinity() -> TestResult {
    init();
    let Some(f) = file(&["irq", "default_smp_affinity"]) else {
        return TestResult::Fail("default_smp_affinity missing");
    };
    let n = nr_cpu_ids();
    // Every CPU, or the irqaffinity= list with the boot CPU added.
    let orig = affinity::irq_default_affinity();
    if String::from_utf8(f.read()).ok() != Some(format!("{}\n", cpumask_hex(&orig, n))) {
        return TestResult::Fail("default_smp_affinity shows irq_default_affinity");
    }
    if f.write(b"0\n") != Err(FsError::InvalidData) {
        return TestResult::Fail("an empty default affinity is -EINVAL");
    }
    if f.write(b"1\n") != Ok(2) {
        return TestResult::Fail("a default affinity with CPU 0 is accepted");
    }
    let r = narf_interrupts::vector::alloc().map(|v| {
        let a = affinity::irq_get_affinity(v);
        let _ = narf_interrupts::vector::free(v);
        a
    });
    let full = format!("{}\n", cpumask_hex(&orig, NR_CPUMASK_BITS));
    let restored = f.write(full.as_bytes());
    match r {
        Err(_) => TestResult::Skip("no free vector"),
        Ok(_) if restored != Ok(full.len()) => TestResult::Fail("restoring the default failed"),
        Ok(a) if a == CpuMask::single(0) => TestResult::Pass,
        Ok(_) => TestResult::Fail("desc_smp_init copies irq_default_affinity"),
    }
}
kernel_test_in!(
    "filesystem/procfs/irq",
    smoke_procfs_irq_default_smp_affinity
);

/// A managed vector's `/proc/irq/N/smp_affinity{,_list}` is 0444 and a
/// write is `-EPERM` (`irq_can_set_affinity_usr` is false for
/// `IRQD_AFFINITY_MANAGED`); `node` shows the device's node. An MSI
/// vector allocated but not started is writable: the mask is stored for
/// startup (`irq_set_affinity_deactivated`).
fn smoke_procfs_irq_managed_is_read_only() -> TestResult {
    init();
    let Ok(v) = narf_interrupts::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let name = format!("{v}");
    let open = |f: &'static str| file(&["irq", name.as_str(), f]);
    let get = |f: &'static str| read(&["irq", name.as_str(), f]);
    let desc = affinity::IrqAffinityDesc {
        mask: CpuMask::single(0),
        is_managed: true,
    };
    let r = (|| {
        affinity::irq_domain_alloc_desc(v, Some(0), Some(&desc)).map_err(|_| "alloc_desc")?;
        let aff = open("smp_affinity_list").ok_or("smp_affinity_list missing")?;
        if aff.perms() != 0o444 || aff.write(b"0\n") != Err(FsError::OperationNotPermitted) {
            return Err("a managed vector refuses user affinity with -EPERM");
        }
        if get("node").as_deref() != Some("0\n")
            || get("smp_affinity_list").as_deref() != Some("0\n")
        {
            return Err("node / smp_affinity_list of a managed vector");
        }
        Ok(())
    })();
    let _ = narf_interrupts::vector::free(v);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    let Ok(v) = narf_interrupts::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let name = format!("{v}");
    let r = (|| {
        affinity::irq_domain_alloc_desc(v, None, None).map_err(|_| "alloc_desc")?;
        let aff = file(&["irq", name.as_str(), "smp_affinity_list"]).ok_or("missing")?;
        if aff.perms() != 0o644 || aff.write(b"0\n") != Ok(2) {
            return Err("an unstarted MSI vector stores a user mask");
        }
        if !affinity::irqd_affinity_was_set(v)
            || affinity::irq_get_affinity(v) != CpuMask::single(0)
        {
            return Err("the stored mask is the next startup's affinity");
        }
        Ok(())
    })();
    let _ = narf_interrupts::vector::free(v);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "filesystem/procfs/irq",
    smoke_procfs_irq_managed_is_read_only
);
