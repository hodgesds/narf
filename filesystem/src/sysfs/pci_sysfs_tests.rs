// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PCI sysfs projection on the machine's real functions, in Linux's
//! formats: per-function attributes, the bus and driver files, the
//! resource / ROM binary files, `/sys/kernel/iommu_groups/` and a
//! remove + rescan round trip. Cases needing hardware the machine lacks
//! (PCIe links, bridges, an IOMMU, an unbound function) check nothing.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_bus::pci_resources::{IORESOURCE_IO, IORESOURCE_MEM, IORESOURCE_PREFETCH};
use narf_bus::{BusDevice, BusKind, PcieAddr};
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::sysfs::pci_dev::{device_kobj, kstrtoul0, sriov_caps_with, sriov_errno};
use crate::sysfs::{bin_ops, get_root, pci_config_read, Kobject};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

fn pci_functions() -> Vec<(BusDevice, PcieAddr, TcbArc<Kobject>)> {
    crate::sysfs::populate_pci_devices();
    narf_bus::snapshot()
        .into_iter()
        .filter_map(|d| {
            let BusKind::Pcie { addr, .. } = d.kind else {
                return None;
            };
            Some((d, addr, device_kobj(addr)?))
        })
        .collect()
}

fn cfg_byte(d: &BusDevice, off: usize) -> Option<u8> {
    let BusKind::Pcie { cfg_phys, .. } = d.kind else {
        return None;
    };
    let mut b = [0u8; 1];
    (pci_config_read(cfg_phys, off, &mut b) == 1).then_some(b[0])
}

fn is_decimal_line(s: &str) -> bool {
    s.strip_suffix('\n')
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
}

fn smoke_sysfs_pci_kstrtoul() -> TestResult {
    let ok: [(&[u8], u64); 7] = [
        (b"1", 1),
        (b"1\n", 1),
        (b"+7", 7),
        (b"0x1f\n", 31),
        (b"0X1F", 31),
        (b"010", 8),
        (b"0", 0),
    ];
    for (input, want) in ok {
        if kstrtoul0(input) != Ok(want) {
            return TestResult::Fail("kstrtoul base 0 rejected or misparsed a number");
        }
    }
    let bad: [&[u8]; 8] = [b"", b"\n", b"1x", b"0x", b"08", b"1\n\n", b" 1", b"-1"];
    for bad in bad {
        if kstrtoul0(bad).is_ok() {
            return TestResult::Fail("kstrtoul base 0 accepted malformed input");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_kstrtoul);

/// `resource` lines: three `0x%016llx` fields (`resource_show`), BAR
/// flags as `decode_bar` builds them, every slot past the header type's
/// BARs empty; 13 lines for an endpoint, 17 for a bridge, whose windows
/// carry `pci_read_bridge_*`'s flags and whose fourth window is empty.
fn smoke_sysfs_pci_resource_format() -> TestResult {
    use crate::sysfs::pci_bar_flags;
    // 32-bit memory, 64-bit prefetchable memory, I/O.
    if pci_bar_flags(0xfebf_0000) != 0x40200
        || pci_bar_flags(0xc000_000c) != 0x0014_220c
        || pci_bar_flags(0x0000_c001) != 0x40101
    {
        return TestResult::Fail("BAR flags differ from decode_bar");
    }
    for (d, _, kobj) in pci_functions() {
        let Some(text) = kobj.attr_show("resource") else {
            return TestResult::Fail("function without a resource file");
        };
        let lines: Vec<&str> = text.lines().collect();
        let header = cfg_byte(&d, 0x0e).map(|h| h & 0x7f);
        let bridge = matches!(header, Some(1 | 2));
        if lines.len() != if bridge { 17 } else { 13 } || !text.ends_with('\n') {
            return TestResult::Fail("resource is not 13 (endpoint) / 17 (bridge) lines");
        }
        let nbars = match header {
            Some(0) => 6,
            Some(1) => 2,
            _ => 1,
        };
        const ZERO: &str = "0x0000000000000000 0x0000000000000000 0x0000000000000000";
        if lines[7..13].iter().any(|l| *l != ZERO) {
            return TestResult::Fail("a VF BAR line is not empty");
        }
        if bridge && lines[16] != ZERO {
            return TestResult::Fail("the fourth bridge window is not empty");
        }
        if header == Some(1) {
            let flags = |l: &str| {
                l.rsplit(' ')
                    .next()
                    .and_then(|f| u64::from_str_radix(f.trim_start_matches("0x"), 16).ok())
            };
            let window_ok =
                |l: &str, kind: u64| l == ZERO || flags(l).is_some_and(|f| f & kind == kind);
            if !window_ok(lines[13], IORESOURCE_IO)
                || !window_ok(lines[14], IORESOURCE_MEM)
                || !window_ok(lines[15], IORESOURCE_MEM | IORESOURCE_PREFETCH)
            {
                return TestResult::Fail("bridge window flags differ from pci_read_bridge_*");
            }
        }
        for (i, line) in lines.iter().enumerate() {
            let fields: Vec<&str> = line.split(' ').collect();
            if fields.len() != 3
                || fields.iter().any(|f| {
                    f.len() != 18
                        || !f.starts_with("0x")
                        || !f[2..]
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
            {
                return TestResult::Fail("resource field is not 0x%016llx");
            }
            if (nbars..6).contains(&i) && fields.iter().any(|f| *f != "0x0000000000000000") {
                return TestResult::Fail("a slot past the header's BARs is not empty");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_resource_format);

fn smoke_sysfs_pci_function_attrs() -> TestResult {
    let functions = pci_functions();
    if functions.is_empty() {
        return TestResult::Skip("no PCI functions");
    }
    let mut boot_vga_ones = 0;
    for (d, addr, kobj) in &functions {
        let show = |n: &str| kobj.attr_show(n);
        if let Some(rev) = cfg_byte(d, 0x08) {
            if show("revision") != Some(format!("0x{rev:02x}\n")) {
                return TestResult::Fail("revision is not the config Revision ID as 0x%02x");
            }
        }
        if !show("enable").is_some_and(|s| is_decimal_line(&s))
            || kobj.attr_mode("enable") != Some(0o644)
        {
            return TestResult::Fail("enable must be a 0644 decimal count");
        }
        let cpulist = show("local_cpulist").unwrap_or_default();
        let cpus = show("local_cpus").unwrap_or_default();
        if !cpulist.ends_with('\n')
            || !cpus.ends_with('\n')
            || !cpus
                .trim_end()
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b',')
        {
            return TestResult::Fail("local_cpus / local_cpulist format");
        }
        if kobj.attr_mode("remove") != Some(0o220)
            || kobj.attr_mode("rescan") != Some(0o200)
            || kobj.attr_show_result("remove").is_ok()
        {
            return TestResult::Fail("remove / rescan must be write-only 0220 / 0200");
        }
        let ovr = show("driver_override").unwrap_or_default();
        let set = narf_bus::pci_driver_core::driver_override(d.addr);
        if ovr != set.map_or_else(|| String::from("(null)\n"), |s| format!("{s}\n")) {
            return TestResult::Fail("driver_override show");
        }
        // `pcie_dev_attrs_are_visible`.
        let pcie = narf_bus::pci_link::is_pcie(d);
        for name in [
            "max_link_speed",
            "max_link_width",
            "current_link_speed",
            "current_link_width",
        ] {
            if kobj.has_attr(name) != pcie {
                return TestResult::Fail("link attributes on exactly the PCIe functions");
            }
        }
        if pcie {
            let speed = show("max_link_speed").unwrap_or_default();
            if !(speed.ends_with(" GT/s PCIe\n") || speed == "Unknown\n") {
                return TestResult::Fail("max_link_speed format");
            }
            if !show("max_link_width").is_some_and(|s| is_decimal_line(&s)) {
                return TestResult::Fail("max_link_width format");
            }
            if let Ok(w) = kobj.attr_show_result("current_link_width") {
                if !is_decimal_line(&w) {
                    return TestResult::Fail("current_link_width format");
                }
            }
        }
        // `pci_bridge_attrs_are_visible`.
        let header = cfg_byte(d, 0x0e).unwrap_or(0) & 0x7f;
        if header == 1 || header == 2 {
            if show("secondary_bus_number") != cfg_byte(d, 0x19).map(|b| format!("{b}\n"))
                || show("subordinate_bus_number") != cfg_byte(d, 0x1a).map(|b| format!("{b}\n"))
            {
                return TestResult::Fail("bridge bus numbers");
            }
            // `reset_subordinate`: write-only, CAP_SYS_ADMIN checked before
            // the number; 0 resets nothing, a non-number is -EINVAL.
            if kobj.attr_mode("reset_subordinate") != Some(0o200) {
                return TestResult::Fail("reset_subordinate must be 0200 on a bridge");
            }
            let (zero, junk) = if crate::caller_capable(21) {
                (Ok(()), Err(FsError::InvalidData))
            } else {
                (
                    Err(FsError::OperationNotPermitted),
                    Err(FsError::OperationNotPermitted),
                )
            };
            if kobj.attr_store("reset_subordinate", b"0\n") != Some(zero)
                || kobj.attr_store("reset_subordinate", b"x\n") != Some(junk)
            {
                return TestResult::Fail("reset_subordinate parsing");
            }
        } else if kobj.has_attr("secondary_bus_number") || kobj.has_attr("reset_subordinate") {
            return TestResult::Fail("bridge attributes on a non-bridge");
        }
        // `boot_vga` only on VGA functions; at most one default.
        if kobj.has_attr("boot_vga") != narf_bus::vgaarb::is_vga(d) {
            return TestResult::Fail("boot_vga visibility");
        }
        match show("boot_vga").as_deref() {
            Some("1\n") => boot_vga_ones += 1,
            Some("0\n") | None => {}
            Some(_) => return TestResult::Fail("boot_vga format"),
        }
        // `aer_stats_attrs_are_visible`.
        let aer = narf_bus::pcie_aer_stats::has_aer(d);
        if kobj.has_attr("aer_dev_correctable") != aer {
            return TestResult::Fail("AER statistics on exactly the AER functions");
        }
        if aer
            && !show("aer_dev_fatal")
                .unwrap_or_default()
                .lines()
                .last()
                .is_some_and(|l| l.starts_with("TOTAL_ERR_FATAL "))
        {
            return TestResult::Fail("aer_dev_fatal total line");
        }
        if kobj.has_attr("aer_rootport_total_err_cor")
            != (aer && narf_bus::pcie_aer_stats::is_rootport(d))
        {
            return TestResult::Fail("root-port AER totals visibility");
        }
        // `msi_irqs/`: one entry per vector, "msi" or "msix".
        let vectors = narf_interrupts::irq_desc::msi_vectors_of(&narf_bus::pci_name(*addr));
        let dir = kobj.get_child("msi_irqs");
        if vectors.is_empty() != dir.is_none() {
            return TestResult::Fail("msi_irqs exists exactly while vectors do");
        }
        if let Some(dir) = dir {
            for (v, msix) in &vectors {
                let want = if *msix { "msix\n" } else { "msi\n" };
                if dir.attr_show(&format!("{v}")).as_deref() != Some(want) {
                    return TestResult::Fail("msi_irqs entry mode");
                }
            }
            if let Some((v, _)) = vectors.iter().find(|(_, msix)| !msix) {
                if show("irq") != Some(format!("{v}\n")) {
                    return TestResult::Fail("irq must show the first MSI vector");
                }
            }
        }
    }
    if boot_vga_ones > 1 {
        return TestResult::Fail("more than one default VGA device");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_function_attrs);

fn smoke_sysfs_pci_bus_and_driver_files() -> TestResult {
    let functions = pci_functions();
    let root = get_root();
    let Some(pci) = root.get_child("bus").and_then(|b| b.get_child("pci")) else {
        return TestResult::Fail("no /sys/bus/pci");
    };
    if pci.attr_mode("rescan") != Some(0o200) || pci.attr_mode("drivers_probe") != Some(0o200) {
        return TestResult::Fail("/sys/bus/pci/{rescan,drivers_probe} must be 0200");
    }
    // `rescan_store`: zero rescans nothing; a non-number is -EINVAL.
    if pci.attr_store("rescan", b"0\n") != Some(Ok(()))
        || pci.attr_store("rescan", b"x\n") != Some(Err(FsError::InvalidData))
    {
        return TestResult::Fail("/sys/bus/pci/rescan parsing");
    }
    if pci.attr_store("drivers_probe", b"ffff:ff:1f.7\n") != Some(Err(FsError::NoDevice)) {
        return TestResult::Fail("drivers_probe of an unknown function must be ENODEV");
    }
    let Some(drivers) = pci.get_child("drivers") else {
        return TestResult::Fail("no /sys/bus/pci/drivers");
    };
    for name in narf_bus::pci_driver_core::driver_names() {
        let Some(dir) = drivers.get_child(name) else {
            return TestResult::Fail("registered driver without a directory");
        };
        for attr in ["bind", "unbind", "new_id", "remove_id"] {
            if dir.attr_mode(attr) != Some(0o200) {
                return TestResult::Fail("driver bind/unbind/new_id/remove_id must be 0200");
            }
        }
        if dir.attr_store("unbind", b"ffff:ff:1f.7\n") != Some(Err(FsError::NoDevice))
            || dir.attr_store("bind", b"ffff:ff:1f.7\n") != Some(Err(FsError::NoDevice))
        {
            return TestResult::Fail("bind/unbind of an unknown function must be ENODEV");
        }
        // `pci_add_dynid` needs vendor and device.
        if dir.attr_store("new_id", b"8086\n") != Some(Err(FsError::InvalidData)) {
            return TestResult::Fail("new_id with one field must be EINVAL");
        }
        if dir.attr_store("remove_id", b"ffff fffe\n") != Some(Err(FsError::NoDevice)) {
            return TestResult::Fail("remove_id of an absent ID must be ENODEV");
        }
    }
    // driver_override round trip on the first function.
    if let Some((d, _, kobj)) = functions.first() {
        let before = narf_bus::pci_driver_core::driver_override(d.addr);
        let r = kobj.attr_store("driver_override", b"no-such-driver\n");
        let shown = kobj.attr_show("driver_override");
        let restore = before.unwrap_or_default();
        let _ = kobj.attr_store("driver_override", restore.as_bytes());
        if r != Some(Ok(())) || shown.as_deref() != Some("no-such-driver\n") {
            return TestResult::Fail("driver_override store / show");
        }
    }
    // Slots: one directory per slot, its three attributes.
    let Some(slots) = pci.get_child("slots") else {
        return TestResult::Fail("no /sys/bus/pci/slots");
    };
    for s in narf_bus::pci_slot::slots() {
        let Some(dir) = slots.get_child(&s.name) else {
            return TestResult::Fail("slot without a directory");
        };
        if dir.attr_show("address") != Some(s.address())
            || !dir.has_attr("max_bus_speed")
            || !dir.has_attr("cur_bus_speed")
        {
            return TestResult::Fail("slot attributes");
        }
    }
    // IOMMU groups: the directory always exists; each group's member
    // links and the members' back links agree.
    let Some(groups_dir) = root
        .get_child("kernel")
        .and_then(|k| k.get_child("iommu_groups"))
    else {
        return TestResult::Fail("no /sys/kernel/iommu_groups");
    };
    let groups = narf_bus::iommu_group::groups();
    if groups_dir.child_names().len() != groups.len() {
        return TestResult::Fail("one directory per IOMMU group");
    }
    for (id, members) in groups {
        let Some(dir) = groups_dir.get_child(&format!("{id}")) else {
            return TestResult::Fail("group without a directory");
        };
        let ty = dir.attr_show("type").unwrap_or_default();
        if !matches!(
            ty.as_str(),
            "DMA\n" | "identity\n" | "DMA-FQ\n" | "blocked\n" | "unknown\n"
        ) {
            return TestResult::Fail("group type format");
        }
        let Some(devs) = dir.get_child("devices") else {
            return TestResult::Fail("group without devices/");
        };
        for m in members {
            let BusKind::Pcie { addr, .. } = m.kind else {
                continue;
            };
            let slot = narf_bus::pci_name(addr);
            if devs.get_symlink(&slot).is_none() {
                return TestResult::Fail("member missing from devices/");
            }
            let link = device_kobj(addr).and_then(|k| k.get_symlink("iommu_group"));
            if link != Some(format!("../../../kernel/iommu_groups/{id}")) {
                return TestResult::Fail("member's iommu_group link");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_bus_and_driver_files);

/// `/sys/bus/pci/drivers_autoprobe`: `%d\n` of the bus flag, on at boot,
/// mode 0644; a first byte of '0' turns it off, anything else back on.
fn smoke_sysfs_pci_drivers_autoprobe() -> TestResult {
    let root = get_root();
    let Some(pci) = root.get_child("bus").and_then(|b| b.get_child("pci")) else {
        return TestResult::Fail("no /sys/bus/pci");
    };
    let saved = narf_bus::pci_driver_core::drivers_autoprobe();
    let result = (|| {
        // No declared mode: the default, 0644 for a file with a store.
        if pci.attr_mode("drivers_autoprobe").is_some()
            || pci.attr_show("drivers_autoprobe").as_deref() != Some("1\n")
        {
            return Err("drivers_autoprobe must read 1 at boot, mode 0644");
        }
        if pci.attr_store("drivers_autoprobe", b"0\n") != Some(Ok(()))
            || pci.attr_show("drivers_autoprobe").as_deref() != Some("0\n")
            || narf_bus::pci_driver_core::drivers_autoprobe()
        {
            return Err("writing 0 did not turn autoprobe off");
        }
        if pci.attr_store("drivers_autoprobe", b"yes\n") != Some(Ok(()))
            || pci.attr_show("drivers_autoprobe").as_deref() != Some("1\n")
            || !narf_bus::pci_driver_core::drivers_autoprobe()
        {
            return Err("a non-'0' write did not turn autoprobe on");
        }
        Ok(())
    })();
    narf_bus::pci_driver_core::set_drivers_autoprobe(saved);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_drivers_autoprobe);

fn smoke_sysfs_pci_resource_files() -> TestResult {
    let mut checked = 0;
    for (d, _, kobj) in pci_functions() {
        let Some(res) = narf_bus::pci_resources::resources(d.addr) else {
            continue;
        };
        for (bar, r) in res.iter().take(6).enumerate() {
            let name = format!("resource{bar}");
            let wc = format!("resource{bar}_wc");
            let len = r.len();
            if len == 0 {
                if kobj.find_bin_attr_key(&name).is_some() {
                    return TestResult::Fail("resource file for an empty BAR");
                }
                continue;
            }
            let Some(key) = kobj.find_bin_attr_key(&name) else {
                return TestResult::Fail("assigned BAR without a resource file");
            };
            if kobj.bin_attr_size(key) != Some(len) || kobj.attr_mode(key) != Some(0o600) {
                return TestResult::Fail("resource file size / mode");
            }
            let mut b3 = [0u8; 3];
            let mut b1 = [0u8; 1];
            if r.flags & IORESOURCE_MEM != 0 {
                // No read or write callback: -EIO; past the end: 0.
                if bin_ops::read(&kobj, key, 0, &mut b1)
                    != Some(Err(FsError::Io(narf_block::BlockError::IOError)))
                    || bin_ops::read(&kobj, key, len, &mut b1) != Some(Ok(0))
                {
                    return TestResult::Fail("memory resource read");
                }
                if bin_ops::validate_mmap(&kobj, key, len.div_ceil(4096) * 4096, 4096)
                    .is_some_and(|r| r.is_ok())
                {
                    return TestResult::Fail("mapping past the BAR accepted");
                }
                let prefetch = r.flags & IORESOURCE_PREFETCH != 0;
                if kobj.find_bin_attr_key(&wc).is_some() != prefetch {
                    return TestResult::Fail("_wc file on exactly the prefetchable BARs");
                }
            } else if r.flags & IORESOURCE_IO != 0 {
                // Only 1-, 2- and 4-byte accesses (no port is touched).
                let want = if cfg!(target_arch = "x86_64") {
                    FsError::InvalidData
                } else {
                    FsError::NoDeviceAddress
                };
                if bin_ops::read(&kobj, key, 0, &mut b3) != Some(Err(want)) {
                    return TestResult::Fail("3-byte port access must fail");
                }
                if bin_ops::write(&kobj, key, len, &b1) != Some(Err(FsError::FileTooLarge)) {
                    return TestResult::Fail("write at the end must be EFBIG");
                }
            }
            checked += 1;
        }
        if let Some(key) = kobj.find_bin_attr_key("rom") {
            let mut b = [0u8; 2];
            if narf_bus::pci_rom::rom_size(&d) != kobj.bin_attr_size(key).unwrap_or(0) {
                return TestResult::Fail("rom size");
            }
            if !narf_bus::pci_rom::rom_enabled(&d)
                && bin_ops::read(&kobj, key, 0, &mut b) != Some(Err(FsError::InvalidData))
            {
                return TestResult::Fail("rom readable before enabling");
            }
        }
    }
    if checked == 0 {
        return TestResult::Skip("no assigned BARs");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_resource_files);

/// An unbound, non-bridge, non-display function other than the host
/// bridge: one whose removal disturbs no driver.
/// Driver-path updates are queued, not applied inline, and the queue
/// applies them in order: a state sync is queued once, an unbind whose
/// driver no longer has the function drops its links, and MSI vectors
/// resync.
fn smoke_sysfs_pci_deferred_updates() -> TestResult {
    use super::{apply_pending, defer, on_event, parse_pci_name, Pending, APPLYING, PENDING};
    use core::sync::atomic::Ordering;
    if parse_pci_name("0000:02:1f.7") != Some(PcieAddr::new(0, 2, 0x1f, 7))
        || parse_pci_name("10001:00:00.0").is_some()
        || parse_pci_name("0000:02:1f").is_some()
    {
        return TestResult::Fail("pci_name parse");
    }
    let Some((d, addr, kobj)) = pci_functions()
        .into_iter()
        .find(|(d, _, _)| narf_bus::pci_driver_core::bound_driver(d.addr).is_none())
    else {
        return TestResult::Skip("no unbound function");
    };
    const DRV: &str = "narf-test-deferred";
    let slot = narf_bus::pci_name(addr);
    // Stand in for an applier so the work cannot drain the queue here.
    if APPLYING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return TestResult::Skip("another context is applying PCI updates");
    }
    super::driver_dir(DRV).add_symlink(slot.clone(), String::from("x"));
    kobj.add_symlink("driver", format!("../../../bus/pci/drivers/{DRV}"));
    defer(Pending::Msi(addr));
    defer(Pending::Msi(addr));
    on_event(&narf_bus::pci_events::PciEvent::Unbound(d, DRV));
    let (msi, unbinds) = {
        let q = PENDING.lock();
        (
            q.iter()
                .filter(|p| matches!(p, Pending::Msi(a) if *a == addr))
                .count(),
            q.iter()
                .filter(|p| matches!(p, Pending::Unbound(_, n) if *n == DRV))
                .count(),
        )
    };
    let linked = kobj.get_symlink("driver").is_some();
    APPLYING.store(false, Ordering::Release);
    apply_pending();
    let unlinked =
        kobj.get_symlink("driver").is_none() && super::driver_dir(DRV).get_symlink(&slot).is_none();
    if let Some(drivers) = get_root()
        .get_child("bus")
        .and_then(|b| b.get_child("pci"))
        .and_then(|p| p.get_child("drivers"))
    {
        drivers.remove_child(DRV);
    }
    if msi != 1 || unbinds != 1 || !linked {
        return TestResult::Fail("driver-path updates must queue (state syncs once)");
    }
    if !unlinked {
        return TestResult::Fail("queued unbind left the links");
    }
    if !PENDING.lock().is_empty() {
        return TestResult::Fail("apply left updates queued");
    }
    let vectors = narf_interrupts::irq_desc::msi_vectors_of(&slot);
    if vectors.is_empty() != kobj.get_child("msi_irqs").is_none() {
        return TestResult::Fail("msi_irqs out of step after apply");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_deferred_updates);

/// KOBJ_BIND / KOBJ_UNBIND as `driver_bound` and `__device_release_driver`
/// send them: `bind` with `DRIVER=` ahead of the bus variables, `unbind`
/// with neither `DRIVER=` nor `MODALIAS=`; and `"bind"` / `"unbind"`
/// written to a `uevent` file name those actions.
fn smoke_sysfs_pci_bind_uevents() -> TestResult {
    use crate::uevent::{UeventAction, UeventReader};
    let action_of = |data| crate::uevent::parse_synth(data).map(|(action, _)| action);
    if UeventAction::Bind.as_str() != "bind"
        || UeventAction::Unbind.as_str() != "unbind"
        || action_of(b"bind\n") != Some(UeventAction::Bind)
        || action_of(b"unbind") != Some(UeventAction::Unbind)
    {
        return TestResult::Fail("bind / unbind action strings");
    }
    let Some((d, addr, kobj)) = pci_functions()
        .into_iter()
        .find(|(d, _, _)| narf_bus::pci_driver_core::bound_driver(d.addr).is_none())
    else {
        return TestResult::Skip("no unbound function");
    };
    const DRV: &str = "narf-test-uevent";
    let slot = narf_bus::pci_name(addr);
    let mut reader = UeventReader::new();
    // A driver that does not hold the function: no links, only the events.
    super::bound(&d, DRV);
    let linked = kobj.get_symlink("driver").is_some();
    super::unbound(&d, DRV);
    let tail = format!("/{slot}");
    let mine: Vec<_> = reader
        .drain(64)
        .into_iter()
        .filter(|e| e.devpath.ends_with(&tail))
        .collect();
    if linked {
        return TestResult::Fail("bind linked a driver that does not hold the function");
    }
    let var = |e: &crate::uevent::UeventEnv, k: &str| {
        e.extras
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    let [bind, unbind] = mine.as_slice() else {
        return TestResult::Fail("expected one bind and one unbind event");
    };
    if bind.action != UeventAction::Bind
        || unbind.action != UeventAction::Unbind
        || bind.subsystem != "pci"
    {
        return TestResult::Fail("bind / unbind actions or subsystem");
    }
    if bind.extras.first().map(|(k, v)| (k.as_str(), v.as_str())) != Some(("DRIVER", DRV))
        || var(bind, "MODALIAS").is_none()
        || var(bind, "PCI_SLOT_NAME").as_deref() != Some(slot.as_str())
    {
        return TestResult::Fail("bind must carry DRIVER= first and the PCI variables");
    }
    if var(unbind, "DRIVER").is_some()
        || var(unbind, "MODALIAS").is_some()
        || var(unbind, "PCI_SLOT_NAME").as_deref() != Some(slot.as_str())
    {
        return TestResult::Fail("unbind must drop DRIVER= and MODALIAS=");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_bind_uevents);

/// An unbound endpoint nothing could bind when a rescan adds it back (no
/// registered driver, dynamic ID or override matches it) and that holds
/// no per-function state a removal drops (an enable reference, a driver
/// override). The kernel-test fixture — QEMU's `edu` (1234:11e8) alone
/// behind a root port, which no driver claims — is preferred.
fn removable_function() -> Option<(BusDevice, PcieAddr)> {
    let drivers = narf_bus::driver_match::registered();
    let candidates: Vec<(BusDevice, PcieAddr)> = pci_functions()
        .into_iter()
        .filter(|(d, _, _)| {
            let class = d.id.class >> 16;
            narf_bus::pci_driver_core::bound_driver(d.addr).is_none()
                && class != 0x06
                && class != 0x03
                && cfg_byte(d, 0x0e).is_some_and(|h| h & 0x7f == 0)
                && narf_bus::pci_remove::on_host_window(d)
                && narf_bus::pci_enable::enable_count(d.addr) == 0
                && narf_bus::pci_driver_core::driver_override(d.addr).is_none()
                && !drivers
                    .iter()
                    .any(|m| narf_bus::pci_driver_core::matches(m, d))
        })
        .map(|(d, addr, _)| (d, addr))
        .collect();
    candidates
        .iter()
        .find(|(d, _)| d.id.vendor == 0x1234 && d.id.device == 0x11e8)
        .or(candidates.first())
        .copied()
}

/// Remove a function through its `remove` file and bring it back with a
/// rescan, leaving the system as it was: the same registry order, the
/// same bindings (no driver binds the re-added function), the same IOMMU
/// group and reset-method list. A function behind a bridge is rescanned
/// on that bridge's buses only, so no other function can appear.
fn smoke_sysfs_pci_remove_rescan() -> TestResult {
    let Some((d, addr)) = removable_function() else {
        return TestResult::Skip("no unbound endpoint without a matching driver");
    };
    let name = narf_bus::pci_name(addr);
    let Some(kobj) = device_kobj(addr) else {
        return TestResult::Fail("function not published");
    };
    let saved_registry = narf_bus::registry::devices();
    let bindings = |v: Vec<(BusDevice, &'static str)>| -> Vec<(narf_bus::BusAddr, &'static str)> {
        v.into_iter().map(|(d, n)| (d.addr, n)).collect()
    };
    let saved_bindings = bindings(narf_bus::driver_match::bound_devices());
    let saved_group = narf_bus::iommu_group::group_id(&d);
    let resettable = narf_bus::pci_reset::reset_supported_at_add(&d);
    let saved_methods = narf_bus::pci_reset::reset_method_show(&d);
    let behind_bridge = narf_bus::pci::upstream_bridge(&d).is_some();
    let root = get_root();
    let Some(pci) = root.get_child("bus").and_then(|b| b.get_child("pci")) else {
        return TestResult::Fail("no /sys/bus/pci");
    };
    let link = || {
        pci.get_child("devices")
            .and_then(|devs| devs.get_symlink(&name))
    };
    if kobj.attr_store("remove", b"1\n") != Some(Ok(())) {
        return TestResult::Fail("remove store failed");
    }
    if narf_bus::find_pci_device(&name).is_some() || device_kobj(addr).is_some() || link().is_some()
    {
        return TestResult::Fail("removed function still registered or published");
    }
    let rescanned = if behind_bridge {
        narf_bus::pci_remove::rescan_device_bus(&super::authority(), &d).is_ok()
    } else {
        pci.attr_store("rescan", b"1\n") == Some(Ok(()))
    };
    super::apply_pending();
    let Some(back) = narf_bus::find_pci_device(&name) else {
        return TestResult::Fail("rescan did not find the function again");
    };
    // Put the registry back in its order (the rescan appended the
    // function); anything else the rescan found stays out of it.
    let now = narf_bus::registry::devices();
    let extra = now
        .iter()
        .filter(|n| !saved_registry.iter().any(|s| s.addr == n.addr))
        .count();
    narf_bus::registry::install(
        saved_registry
            .iter()
            .map(|s| if s.addr == back.addr { back } else { *s })
            .collect(),
    );
    if resettable && narf_bus::pci_reset::reset_method_show(&back) != saved_methods {
        let _ = narf_bus::pci_reset::reset_method_store(&back, saved_methods.as_bytes());
    }
    if !rescanned {
        return TestResult::Fail("rescan failed");
    }
    if extra != 0 {
        return TestResult::Fail("rescan added functions besides the removed one");
    }
    if back.id.vendor != d.id.vendor || back.id.device != d.id.device {
        return TestResult::Fail("rescanned function has another identity");
    }
    let Some(kobj) = device_kobj(addr) else {
        return TestResult::Fail("rescanned function not published");
    };
    if kobj.attr_show("vendor") != Some(format!("0x{:04x}\n", d.id.vendor)) || link().is_none() {
        return TestResult::Fail("rescanned function's attributes or bus link");
    }
    if bindings(narf_bus::driver_match::bound_devices()) != saved_bindings
        || kobj.get_symlink("driver").is_some()
    {
        return TestResult::Fail("bindings changed across remove + rescan");
    }
    if narf_bus::iommu_group::group_id(&back) != saved_group {
        return TestResult::Fail("IOMMU group changed across remove + rescan");
    }
    let order: Vec<_> = narf_bus::registry::devices()
        .iter()
        .map(|d| d.addr)
        .collect();
    if order != saved_registry.iter().map(|d| d.addr).collect::<Vec<_>>() {
        return TestResult::Fail("registry order not restored");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_remove_rescan);

/// #4077: the SR-IOV capability walk behind `sriov_totalvfs` /
/// `sriov_numvfs` visibility, and the hook-errno mapping.
fn smoke_sysfs_pci_sriov_caps_walk() -> TestResult {
    // Config image: AER cap (0x0001) at 0x100 chaining to SR-IOV
    // (0x0010) at 0x140; TotalVFs 8, NumVFs 2.
    let mut config = [0u8; 0x200];
    let put = |config: &mut [u8], at: usize, value: u32| {
        config[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    put(&mut config, 0x100, 0x0001 | (0x140 << 20));
    put(&mut config, 0x140, 0x0010);
    put(&mut config, 0x140 + 0x0c, 8 << 16); // InitialVFs 0, TotalVFs 8
    put(&mut config, 0x140 + 0x10, 2); // NumVFs 2
    fn read(config: &[u8], offset: usize) -> Option<u32> {
        config
            .get(offset..offset + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    let Some(caps) = sriov_caps_with(|offset| read(&config, offset)) else {
        return TestResult::Fail("SR-IOV capability not found in fixture");
    };
    if caps.total_vfs != 8 || caps.num_vfs != 2 || caps.pos != 0x140 {
        return TestResult::Fail("SR-IOV capability decoded wrong");
    }
    // No SR-IOV cap: chain ends after AER.
    put(&mut config, 0x100, 0x0001);
    if sriov_caps_with(|offset| read(&config, offset)).is_some() {
        return TestResult::Fail("SR-IOV capability invented");
    }
    // A self-chaining header terminates (bounded walk).
    put(&mut config, 0x100, 0x0001 | (0x100 << 20));
    if sriov_caps_with(|offset| read(&config, offset)).is_some() {
        return TestResult::Fail("cyclic ext-cap chain not bounded");
    }
    if sriov_errno(22) != FsError::InvalidData
        || sriov_errno(16) != FsError::Busy
        || sriov_errno(95) != FsError::OperationNotSupported
    {
        return TestResult::Fail("SR-IOV errno mapping drift");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs_pci", smoke_sysfs_pci_sriov_caps_walk);
