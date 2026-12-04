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
        if cpumask_hex(mask, bits) != want {
            return TestResult::Fail("cpumask_hex differs from bitmap_string");
        }
    }
    let list = [
        (0b1111u64, 4u32, "0-3"),
        (0b1011, 4, "0-1,3"),
        (0, 4, ""),
        (0b10101, 8, "0,2,4"),
        (u64::MAX, 2, "0-1"),
    ];
    for (mask, bits, want) in list {
        if cpumask_list(mask, bits) != want {
            return TestResult::Fail("cpumask_list differs from bitmap_list_string");
        }
    }
    // bitmap_parse with nr_cpumask_bits = 64: two 32-bit chunks at most,
    // even when the extra chunk is zero.
    let parse: [(&[u8], Result<u64, MaskParseError>); 9] = [
        (b"f\n", Ok(0xf)),
        (b"00000001,00000002", Ok(0x1_0000_0002)),
        (b" 3 ", Ok(3)),
        (b"", Ok(0)),
        (b"xyz", Err(MaskParseError::Invalid)),
        (b"1,00000000,00000000", Err(MaskParseError::Overflow)),
        (b"0,00000000,00000001", Err(MaskParseError::Overflow)),
        (b"123456789", Err(MaskParseError::Overflow)),
        (b"1 2", Ok(0x1_0000_0002)),
    ];
    for (buf, want) in parse {
        if bitmap_parse(buf) != want {
            return TestResult::Fail("bitmap_parse differs from Linux");
        }
    }
    let parselist: [(&[u8], Result<u64, MaskParseError>); 10] = [
        (b"0\n", Ok(1)),
        (b"0-3,5", Ok(0b10_1111)),
        (b"0-7:2/4", Ok(0b0011_0011)),
        (b"N", Ok(1 << 63)),
        (b"3-1", Err(MaskParseError::Invalid)),
        (b"64", Err(MaskParseError::Range)),
        (b",0,,1 ", Ok(0b11)),
        (b"0-3:5/4", Err(MaskParseError::Invalid)),
        (b"all:1/32", Ok(1 | 1 << 32)),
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
        if get("smp_affinity") != Some(format!("{}\n", cpumask_hex(u64::MAX, n))) {
            return Err("a new descriptor shows irq_default_affinity");
        }
        if get("affinity_hint") != Some(format!("{}\n", cpumask_hex(0, n)))
            || get("effective_affinity_list").as_deref() != Some("\n")
            || get("node").as_deref() != Some("0\n")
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
            63,
        );
        if aff.perms() != 0o644 {
            return Err("a movable vector's smp_affinity_list is 0644");
        }
        if aff.write(b"63\n") != Err(FsError::InvalidData) {
            return Err("a mask with no online CPU is -EINVAL");
        }
        MOVED_TO.store(usize::MAX, Ordering::Release);
        if aff.write(b"0\n") != Ok(2) || MOVED_TO.load(Ordering::Acquire) != 0 {
            return Err("write_irq_affinity must call irq_set_affinity");
        }
        if get("smp_affinity_list").as_deref() != Some("0\n")
            || get("smp_affinity") != Some(format!("{}\n", cpumask_hex(1, n)))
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
    if String::from_utf8(f.read()).ok() != Some(format!("{}\n", cpumask_hex(u64::MAX, n))) {
        return TestResult::Fail("irq_default_affinity starts as every CPU");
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
    let restored = f.write(b"ffffffff,ffffffff\n");
    match r {
        Err(_) => TestResult::Skip("no free vector"),
        Ok(_) if restored != Ok(18) => TestResult::Fail("restoring the default failed"),
        Ok(1) => TestResult::Pass,
        Ok(_) => TestResult::Fail("desc_smp_init copies irq_default_affinity"),
    }
}
kernel_test_in!(
    "filesystem/procfs/irq",
    smoke_procfs_irq_default_smp_affinity
);
