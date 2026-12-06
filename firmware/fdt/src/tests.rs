// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Subsystem smokes for `narf-firmware-fdt`. All FDT smoke tests
//! live here so the crate is self-contained.

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::{self as fdt, Reservation};

extern crate alloc;
use alloc::vec::Vec;

/// A node's name paired with its list of `(property name, property value)` pairs.
type NodeSpec<'a> = (&'a str, &'a [(&'a str, &'a [u8])]);

/// Build a minimal FDT blob for tests.
///
/// Produces a header + struct block + strings block. Optional
/// reservations can be supplied; an all-zeros terminator is added.
fn build_blob(
    boot_cpuid: u32,
    reservations: &[(u64, u64)],
    root_props: &[(&str, &[u8])],
    nodes: &[NodeSpec],
) -> Vec<u8> {
    // 1) Build the strings block: NUL-terminated property names,
    //    deduped via a linear scan.
    let mut strings: Vec<u8> = Vec::new();
    let intern = |strings: &mut Vec<u8>, name: &str| -> u32 {
        // search for an existing identical run.
        let target = name.as_bytes();
        let mut i = 0;
        while i + target.len() < strings.len() {
            if &strings[i..i + target.len()] == target && strings[i + target.len()] == 0 {
                return i as u32;
            }
            i += 1;
        }
        let off = strings.len() as u32;
        strings.extend_from_slice(target);
        strings.push(0);
        off
    };

    // 2) Build the struct block.
    let mut s: Vec<u8> = Vec::new();

    // Root open: BEGIN_NODE + empty name + 4-byte alignment.
    s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
    s.push(0);
    s.push(0);
    s.push(0);
    s.push(0); // empty name (NUL + 3 pad)

    for (pname, pval) in root_props {
        let off = intern(&mut strings, pname);
        s.extend_from_slice(&fdt::FDT_PROP.to_be_bytes());
        s.extend_from_slice(&(pval.len() as u32).to_be_bytes());
        s.extend_from_slice(&off.to_be_bytes());
        s.extend_from_slice(pval);
        while s.len() % 4 != 0 {
            s.push(0);
        }
    }

    for (node_path, props) in nodes {
        let mut opened = 0;
        for node_name in node_path.split('/') {
            s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
            s.extend_from_slice(node_name.as_bytes());
            s.push(0);
            while s.len() % 4 != 0 {
                s.push(0);
            }
            opened += 1;
        }

        for (pname, pval) in *props {
            let off = intern(&mut strings, pname);
            s.extend_from_slice(&fdt::FDT_PROP.to_be_bytes());
            s.extend_from_slice(&(pval.len() as u32).to_be_bytes());
            s.extend_from_slice(&off.to_be_bytes());
            s.extend_from_slice(pval);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }

        for _ in 0..opened {
            s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
        }
    }

    s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes()); // close root
    s.extend_from_slice(&fdt::FDT_END.to_be_bytes());

    let struct_size = s.len() as u32;
    let strings_size = strings.len() as u32;

    // 3) Memory reserve map.
    let mut rsv: Vec<u8> = Vec::new();
    for (addr, size) in reservations {
        rsv.extend_from_slice(&addr.to_be_bytes());
        rsv.extend_from_slice(&size.to_be_bytes());
    }
    rsv.extend_from_slice(&0u64.to_be_bytes());
    rsv.extend_from_slice(&0u64.to_be_bytes());

    // 4) Layout.
    //   header (40) + rsvmap + struct + strings
    let off_rsvmap = 40u32;
    let off_struct = off_rsvmap + rsv.len() as u32;
    let off_strings = off_struct + struct_size;
    let totalsize = off_strings + strings_size;

    let mut out: Vec<u8> = Vec::with_capacity(totalsize as usize);
    out.extend_from_slice(&fdt::FDT_MAGIC.to_be_bytes());
    out.extend_from_slice(&totalsize.to_be_bytes());
    out.extend_from_slice(&off_struct.to_be_bytes());
    out.extend_from_slice(&off_strings.to_be_bytes());
    out.extend_from_slice(&off_rsvmap.to_be_bytes());
    out.extend_from_slice(&17u32.to_be_bytes()); // version
    out.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version
    out.extend_from_slice(&boot_cpuid.to_be_bytes());
    out.extend_from_slice(&strings_size.to_be_bytes());
    out.extend_from_slice(&struct_size.to_be_bytes());
    out.extend_from_slice(&rsv);
    out.extend_from_slice(&s);
    out.extend_from_slice(&strings);
    out
}

fn smoke_fdt_header_round_trip() -> TestResult {
    let blob = build_blob(0, &[], &[], &[]);
    let hdr = fdt::parse_header(&blob).expect("header");
    if hdr.magic != fdt::FDT_MAGIC {
        return TestResult::Fail("magic");
    }
    if hdr.version != 17 {
        return TestResult::Fail("version");
    }
    if hdr.boot_cpuid_phys != 0 {
        return TestResult::Fail("boot cpu");
    }
    if hdr.totalsize as usize != blob.len() {
        return TestResult::Fail("totalsize");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_header_round_trip);

fn smoke_fdt_header_rejects_incompatible_or_oob_layout() -> TestResult {
    let blob = build_blob(0, &[], &[], &[]);
    let mut old = blob.clone();
    old[20..24].copy_from_slice(&16u32.to_be_bytes());
    if fdt::parse_header(&old).is_some() {
        return TestResult::Fail("accepted pre-v17 blob");
    }
    let mut oob = blob;
    let beyond = (oob.len() as u32 + 4).to_be_bytes();
    oob[36..40].copy_from_slice(&beyond);
    if fdt::parse_header(&oob).is_some() {
        return TestResult::Fail("accepted out-of-bounds structure block");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/fdt",
    smoke_fdt_header_rejects_incompatible_or_oob_layout
);

fn smoke_fdt_walk_minimal() -> TestResult {
    let nodes = &[("memory@0", &[("device_type", b"memory\0" as &[u8])][..])];
    let blob = build_blob(0, &[], &[], nodes);
    let mut saw = false;
    let mut prop_count = 0u32;
    fdt::walk_nodes(&blob, |path, props| {
        if path.matches(&["memory@0"]) {
            saw = true;
            for (name, _value) in props {
                if name == "device_type" {
                    prop_count += 1;
                }
            }
        }
    });
    if !saw {
        return TestResult::Fail("memory@0 not visited");
    }
    if prop_count != 1 {
        return TestResult::Fail("device_type prop missing");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_walk_minimal);

fn smoke_fdt_chosen_bootargs() -> TestResult {
    let nodes = &[("chosen", &[("bootargs", b"console=ttyAMA0\0" as &[u8])][..])];
    let blob = build_blob(0, &[], &[], nodes);
    let bargs = fdt::chosen_bootargs(&blob).expect("bootargs");
    if bargs.as_str() != "console=ttyAMA0" {
        return TestResult::Fail("bootargs mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_chosen_bootargs);

/// The five `/chosen` EFI handoff properties (Linux names) round
/// trip through the reader; a missing property reports absent.
fn smoke_fdt_chosen_efi_params() -> TestResult {
    let nodes = &[(
        "chosen",
        &[
            (
                "linux,uefi-system-table",
                0x7FE8_1018u64.to_be_bytes().as_slice(),
            ),
            (
                "linux,uefi-mmap-start",
                0x7F00_0000u64.to_be_bytes().as_slice(),
            ),
            ("linux,uefi-mmap-size", 0x280u32.to_be_bytes().as_slice()),
            ("linux,uefi-mmap-desc-size", 40u32.to_be_bytes().as_slice()),
            ("linux,uefi-mmap-desc-ver", 1u32.to_be_bytes().as_slice()),
        ][..],
    )];
    let blob = build_blob(0, &[], &[], nodes);
    let params = fdt::chosen_efi_params(&blob).expect("efi params");
    if params.system_table != 0x7FE8_1018
        || params.mmap_start != 0x7F00_0000
        || params.mmap_size != 0x280
        || params.desc_size != 40
        || params.desc_ver != 1
    {
        return TestResult::Fail("efi params mismatch");
    }
    // One property missing: absent, not a partial read.
    let nodes = &[(
        "chosen",
        &[
            (
                "linux,uefi-system-table",
                0x7FE8_1018u64.to_be_bytes().as_slice(),
            ),
            (
                "linux,uefi-mmap-start",
                0x7F00_0000u64.to_be_bytes().as_slice(),
            ),
        ][..],
    )];
    let blob = build_blob(0, &[], &[], nodes);
    if fdt::chosen_efi_params(&blob).is_some() {
        return TestResult::Fail("partial efi params should be absent");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_chosen_efi_params);

/// The writer appends `/chosen` properties into slack and the
/// reader sees them; a same-length re-insert overwrites in place;
/// no slack reports `OutOfSpace` without touching the blob.
fn smoke_fdt_writer_chosen_props() -> TestResult {
    let nodes = &[("chosen", &[("bootargs", b"narf\0" as &[u8])][..])];
    let base = build_blob(0, &[], &[], nodes);
    let mut buf = base.clone();
    buf.resize(base.len() + 1024, 0);
    match fdt::writer::insert_chosen_u64_prop(&mut buf, "linux,uefi-system-table", 0x7FE8_1018) {
        Ok(_) => {}
        Err(_) => return TestResult::Fail("insert system-table"),
    }
    match fdt::writer::insert_chosen_u32_prop(&mut buf, "linux,uefi-mmap-size", 0x280) {
        Ok(t) => {
            if t as usize > buf.len() {
                return TestResult::Fail("totalsize past buffer");
            }
        }
        Err(_) => return TestResult::Fail("insert mmap-size"),
    }
    let params = fdt::chosen_efi_params(&buf);
    if params.is_some() {
        return TestResult::Fail("partial params should be absent");
    }
    match fdt::writer::insert_chosen_u64_prop(&mut buf, "linux,uefi-mmap-start", 0x7F00_0000) {
        Ok(_) => {}
        Err(_) => return TestResult::Fail("insert mmap-start"),
    }
    match fdt::writer::insert_chosen_u32_prop(&mut buf, "linux,uefi-mmap-desc-size", 40) {
        Ok(_) => {}
        Err(_) => return TestResult::Fail("insert desc-size"),
    }
    let totalsize =
        match fdt::writer::insert_chosen_u32_prop(&mut buf, "linux,uefi-mmap-desc-ver", 1) {
            Ok(t) => t,
            Err(_) => return TestResult::Fail("insert desc-ver"),
        };
    let params = fdt::chosen_efi_params(&buf[..totalsize as usize]).expect("efi params");
    if params.system_table != 0x7FE8_1018
        || params.mmap_start != 0x7F00_0000
        || params.mmap_size != 0x280
        || params.desc_size != 40
        || params.desc_ver != 1
    {
        return TestResult::Fail("written efi params mismatch");
    }
    // The original bootargs survives the struct-block shift.
    let bargs = fdt::chosen_bootargs(&buf[..totalsize as usize]).expect("bootargs");
    if bargs.as_str() != "narf" {
        return TestResult::Fail("bootargs lost after insert");
    }
    // Same-name, same-length re-insert overwrites in place and
    // does not grow the blob.
    let totalsize2 =
        match fdt::writer::insert_chosen_u64_prop(&mut buf, "linux,uefi-system-table", 0x7FE8_2000)
        {
            Ok(t) => t,
            Err(_) => return TestResult::Fail("overwrite system-table"),
        };
    if totalsize2 != totalsize {
        return TestResult::Fail("overwrite should not grow totalsize");
    }
    let params = fdt::chosen_efi_params(&buf[..totalsize as usize]).expect("efi params");
    if params.system_table != 0x7FE8_2000 {
        return TestResult::Fail("overwrite value mismatch");
    }
    // No slack: OutOfSpace, blob untouched.
    let mut tight = base.clone();
    let before = tight.clone();
    if fdt::writer::insert_chosen_u64_prop(&mut tight, "linux,uefi-system-table", 1)
        != Err(fdt::writer::WriterError::OutOfSpace)
    {
        return TestResult::Fail("expected OutOfSpace without slack");
    }
    if tight != before {
        return TestResult::Fail("failed insert modified the blob");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_writer_chosen_props);

/// The guest cmdline cargo narf builds on an affected-filter test run
/// (#960): a ~430-byte `test_subsystem=` include list followed by the
/// `test_subsystem_exclude=` token. The exclude token starts past
/// byte 440, so the old 256-byte `chosen_bootargs` cap silently
/// dropped it (and the last wanted subsystems) on the FDT path.
fn affected_filter_append() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"test_subsystem=");
    v.extend_from_slice(b"aarch64,audio,bluetooth,drivers/gpu,drivers/graphics,drivers/input,drivers/sound,drivers/usb,drivers/virtio,drivers/wireless/ath10k,drivers/wireless/ath11k,drivers/wireless/ath9k,drivers/wireless/brcmfmac,drivers/wireless/cyw43439,drivers/wireless/e2e,drivers/wireless/iwlwifi,drivers/wireless/qualcomm,drivers/wireless/rtl8xxxu,drivers/wireless/rtlwifi,drivers/wireless/rtw88,drivers/wireless/rtw89,fb,frame,verification,wireless");
    v.extend_from_slice(b" test_subsystem_exclude=drivers/gpu");
    v
}

fn smoke_fdt_chosen_bootargs_long_append_survives() -> TestResult {
    let append = affected_filter_append();
    // Shape sanity: the append must actually exercise the old cap —
    // the exclude token has to start past byte 255.
    let exclude_len = b"test_subsystem_exclude=drivers/gpu".len();
    if append.len() <= 256 || append.len() - exclude_len <= 255 {
        return TestResult::Fail("fixture append does not cross the old 256-byte cap");
    }
    let mut value = append.clone();
    value.push(0);
    let nodes = &[("chosen", &[("bootargs", value.as_slice())][..])];
    let blob = build_blob(0, &[], &[], nodes);
    let bargs = fdt::chosen_bootargs(&blob).expect("bootargs");
    if bargs.len() != append.len() {
        return TestResult::Fail("long bootargs truncated at the FDT layer");
    }
    if bargs.as_bytes() != append.as_slice() {
        return TestResult::Fail("long bootargs content mismatch");
    }
    if !bargs
        .as_str()
        .ends_with("test_subsystem_exclude=drivers/gpu")
    {
        return TestResult::Fail("trailing exclude token lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/fdt",
    smoke_fdt_chosen_bootargs_long_append_survives
);

fn smoke_fdt_chosen_bootargs_oversized_clips_at_cap() -> TestResult {
    // A bootargs past BOOTARGS_CAP is clipped to exactly the cap.
    // That exact-width result is the signal the boot store's
    // truncation warning relies on (its keep-limit is one byte below
    // the cap, so a clipped value can never fit silently).
    let mut value = Vec::new();
    value.resize(fdt::BOOTARGS_CAP + 64, b'a');
    value.push(0);
    let nodes = &[("chosen", &[("bootargs", value.as_slice())][..])];
    let blob = build_blob(0, &[], &[], nodes);
    let bargs = fdt::chosen_bootargs(&blob).expect("bootargs");
    if bargs.len() != fdt::BOOTARGS_CAP {
        return TestResult::Fail("oversized bootargs not clipped at BOOTARGS_CAP");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/fdt",
    smoke_fdt_chosen_bootargs_oversized_clips_at_cap
);

fn smoke_fdt_memory_ranges() -> TestResult {
    // DTSpec 2.3.5: root-default cells are <2> (8-byte addr) and <1> (4-byte size).
    let mut reg = Vec::new();
    reg.extend_from_slice(&0x4000_0000u64.to_be_bytes());
    reg.extend_from_slice(&0x1000_0000u32.to_be_bytes());
    let nodes = &[(
        "memory@40000000",
        &[
            ("device_type", b"memory\0" as &[u8]),
            ("reg", reg.as_slice()),
        ][..],
    )];
    let blob = build_blob(0, &[], &[], nodes);
    let mut out = [Reservation::default(); 4];
    let n = fdt::copy_memory_ranges(&blob, &mut out);
    if n != 1 || out[0].addr != 0x4000_0000 || out[0].size != 0x1000_0000 {
        return TestResult::Fail("memory range mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_memory_ranges);

fn smoke_fdt_reservations() -> TestResult {
    let blob = build_blob(
        0,
        &[(0xC000_0000, 0x10_0000), (0xD000_0000, 0x40_0000)],
        &[],
        &[],
    );
    let mut out = [Reservation::default(); 4];
    let n = match fdt::copy_reservations(&blob, &mut out) {
        Some(n) => n,
        None => return TestResult::Fail("valid reserve map rejected"),
    };
    if n != 2
        || out[0]
            != (Reservation {
                addr: 0xC000_0000,
                size: 0x10_0000,
            })
        || out[1]
            != (Reservation {
                addr: 0xD000_0000,
                size: 0x40_0000,
            })
    {
        return TestResult::Fail("reserve map mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_reservations);

/// SEC-F7 (#1302): a reserve map with no terminator must be
/// rejected, not scanned into the struct block. The fixture
/// overwrites the all-zeros terminator with a second entry, so
/// the scan would have to cross `off_dt_struct` to terminate.
fn smoke_fdt_reserve_map_unterminated_rejected() -> TestResult {
    let mut blob = build_blob(0, &[(0xC000_0000, 0x10_0000)], &[], &[]);
    let hdr = fdt::parse_header(&blob).expect("header");
    let term = hdr.off_mem_rsvmap as usize + 16;
    blob[term..term + 8].copy_from_slice(&0xE000_0000u64.to_be_bytes());
    blob[term + 8..term + 16].copy_from_slice(&0x1000u64.to_be_bytes());
    let mut out = [Reservation::default(); 4];
    if fdt::copy_reservations(&blob, &mut out).is_some() {
        return TestResult::Fail("unterminated reserve map accepted");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_reserve_map_unterminated_rejected);

/// SEC-F7 (#1302): a node name with no NUL before `struct_end`
/// must abort the walk — the node is never visited, so no
/// strings-block bytes become a node name.
fn smoke_fdt_unterminated_node_name_aborts_walk() -> TestResult {
    let nodes = &[("memory@0", &[("device_type", b"memory\0" as &[u8])][..])];
    let mut blob = build_blob(0, &[], &[], nodes);
    let hdr = fdt::parse_header(&blob).expect("header");
    let struct_start = hdr.off_dt_struct as usize;
    let struct_end = struct_start + hdr.size_dt_struct as usize;
    // Find the child BEGIN_NODE: the second FDT_BEGIN_NODE token.
    let mut seen_begin = 0;
    let mut name_start = None;
    let mut cur = struct_start;
    while cur + 4 <= struct_end {
        let token = u32::from_be_bytes([blob[cur], blob[cur + 1], blob[cur + 2], blob[cur + 3]]);
        if token == fdt::FDT_BEGIN_NODE {
            seen_begin += 1;
            if seen_begin == 2 {
                name_start = Some(cur + 4);
                break;
            }
        }
        cur += 4;
    }
    let Some(name_start) = name_start else {
        return TestResult::Fail("child BEGIN_NODE not found in fixture");
    };
    // Corrupt the name: no NUL anywhere up to struct_end.
    for b in blob[name_start..struct_end].iter_mut() {
        *b = b'X';
    }
    let mut visited_any = false;
    fdt::walk_nodes(&blob, |_path, _props| {
        visited_any = true;
    });
    if visited_any {
        return TestResult::Fail("walk visited a node with an unterminated name");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_unterminated_node_name_aborts_walk);

/// SEC-F7 (#1302): a property whose declared length runs past
/// `struct_end` (but stays inside the blob, reaching into the
/// strings block) must not be yielded, and the walk must end.
fn smoke_fdt_prop_payload_past_struct_end_not_yielded() -> TestResult {
    let nodes = &[("memory@0", &[("device_type", b"memory\0" as &[u8])][..])];
    let mut blob = build_blob(0, &[], &[], nodes);
    let hdr = fdt::parse_header(&blob).expect("header");
    let struct_start = hdr.off_dt_struct as usize;
    let struct_end = struct_start + hdr.size_dt_struct as usize;
    // Find the first FDT_PROP token and inflate its declared
    // length so the payload ends 4 bytes past struct_end.
    let mut prop_at = None;
    let mut cur = struct_start;
    while cur + 4 <= struct_end {
        let token = u32::from_be_bytes([blob[cur], blob[cur + 1], blob[cur + 2], blob[cur + 3]]);
        if token == fdt::FDT_PROP {
            prop_at = Some(cur);
            break;
        }
        cur += 4;
    }
    let Some(prop_at) = prop_at else {
        return TestResult::Fail("FDT_PROP not found in fixture");
    };
    let payload_start = prop_at + 12;
    let len = (struct_end - payload_start + 4) as u32;
    // Shape sanity: the inflated payload must stay inside the
    // blob (reaching the strings block) or the fixture would not
    // discriminate the struct_end bound from the blob.len bound.
    if struct_end + 4 > blob.len() {
        return TestResult::Fail("fixture payload does not reach the strings block");
    }
    blob[prop_at + 4..prop_at + 8].copy_from_slice(&len.to_be_bytes());
    let mut saw_node = false;
    let mut saw_prop = false;
    fdt::walk_nodes(&blob, |path, props| {
        if path.matches(&["memory@0"]) {
            saw_node = true;
            for (name, _value) in props {
                if name == "device_type" {
                    saw_prop = true;
                }
            }
        }
    });
    if !saw_node {
        return TestResult::Fail("node not visited");
    }
    if saw_prop {
        return TestResult::Fail("property with payload past struct_end was yielded");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/fdt",
    smoke_fdt_prop_payload_past_struct_end_not_yielded
);

/// SEC-F7 (#1302): header rejects a reserve map starting past
/// `totalsize` and struct/strings blocks that overlap.
fn smoke_fdt_header_rejects_reserve_past_total_and_overlap() -> TestResult {
    let blob = build_blob(0, &[], &[], &[]);
    let hdr = fdt::parse_header(&blob).expect("header");
    let mut bad_rsv = blob.clone();
    bad_rsv[16..20].copy_from_slice(&(hdr.totalsize + 8).to_be_bytes());
    if fdt::parse_header(&bad_rsv).is_some() {
        return TestResult::Fail("accepted reserve map past totalsize");
    }
    let mut overlap = blob.clone();
    overlap[12..16].copy_from_slice(&(hdr.off_dt_struct + 4).to_be_bytes());
    if fdt::parse_header(&overlap).is_some() {
        return TestResult::Fail("accepted overlapping struct/strings blocks");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/fdt",
    smoke_fdt_header_rejects_reserve_past_total_and_overlap
);

fn smoke_fdt_reserved_memory_static_ranges() -> TestResult {
    let mut reg = Vec::new();
    reg.extend_from_slice(&0x7800_0000u64.to_be_bytes());
    reg.extend_from_slice(&0x0080_0000u32.to_be_bytes());
    let nodes = &[(
        "reserved-memory/framebuffer@78000000",
        &[
            ("reg", reg.as_slice()),
            ("no-map", &[] as &[u8]),
            ("compatible", b"shared-dma-pool\0" as &[u8]),
        ][..],
    )];
    let blob = build_blob(0, &[], &[], nodes);
    let mut out = [fdt::ReservedRegion::default(); 2];
    let n = fdt::copy_reserved_memory_ranges(&blob, &mut out);
    if n != 1
        || out[0].addr != 0x7800_0000
        || out[0].size != 0x0080_0000
        || !out[0].no_map
        || out[0].reusable
    {
        return TestResult::Fail("reserved-memory static range mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_reserved_memory_static_ranges);

fn smoke_fdt_reserved_memory_rejects_conflicting_flags() -> TestResult {
    let mut reg = Vec::new();
    reg.extend_from_slice(&0x7900_0000u64.to_be_bytes());
    reg.extend_from_slice(&0x0010_0000u32.to_be_bytes());
    let nodes = &[(
        "reserved-memory/bad@79000000",
        &[
            ("reg", reg.as_slice()),
            ("no-map", &[] as &[u8]),
            ("reusable", &[] as &[u8]),
        ][..],
    )];
    let blob = build_blob(0, &[], &[], nodes);
    let mut out = [fdt::ReservedRegion::default(); 1];
    if fdt::copy_reserved_memory_ranges(&blob, &mut out) != 0 {
        return TestResult::Fail("accepted no-map plus reusable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/fdt",
    smoke_fdt_reserved_memory_rejects_conflicting_flags
);

fn smoke_fdt_cells_inheritance() -> TestResult {
    // Explicitly set 2/2 in root.
    let addr_cells = 2u32.to_be_bytes();
    let size_cells = 2u32.to_be_bytes();
    let root_props = &[
        ("#address-cells", &addr_cells[..]),
        ("#size-cells", &size_cells[..]),
    ];

    let mut reg = Vec::new();
    reg.extend_from_slice(&0x4000_0000u64.to_be_bytes());
    reg.extend_from_slice(&0x1000_0000u64.to_be_bytes());

    let nodes = &[(
        "memory@40000000",
        &[
            ("device_type", b"memory\0" as &[u8]),
            ("reg", reg.as_slice()),
        ][..],
    )];
    let blob = build_blob(0, &[], root_props, nodes);
    let mut out = [Reservation::default(); 2];
    let n = fdt::copy_memory_ranges(&blob, &mut out);
    if n != 1 || out[0].addr != 0x4000_0000 || out[0].size != 0x1000_0000 {
        return TestResult::Fail("explicit 2/2 cells decoding");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_cells_inheritance);

fn smoke_fdt_compatible_match() -> TestResult {
    let zero_reg = 0u128.to_be_bytes();
    let nodes = &[
        (
            "uart@9000000",
            &[
                ("compatible", b"arm,pl011\0arm,primecell\0" as &[u8]),
                ("reg", &zero_reg[..]),
            ][..],
        ),
        (
            "eth@a003000",
            &[("compatible", b"virtio,mmio\0" as &[u8])][..],
        ),
    ];
    let blob = build_blob(0, &[], &[], nodes);
    let mut hits = 0u32;
    fdt::for_each_compatible(&blob, "arm,pl011", |path, _props, _cells| {
        if path.last_segment() == "uart@9000000" {
            hits += 1;
        }
    });
    if hits != 1 {
        return TestResult::Fail("expected exactly 1 pl011 match");
    }
    let mut other = 0u32;
    fdt::for_each_compatible(&blob, "nonexistent,bogus", |_p, _pr, _c| other += 1);
    if other != 0 {
        return TestResult::Fail("bogus compat matched");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_compatible_match);

fn smoke_fdt_phandle_lookup() -> TestResult {
    let phandle_buf = 7u32.to_be_bytes();
    let icells_buf = 3u32.to_be_bytes();
    let nodes = &[(
        "intc@8000000",
        &[
            ("phandle", &phandle_buf[..]),
            ("#interrupt-cells", &icells_buf[..]),
        ][..],
    )];
    let blob = build_blob(0, &[], &[], nodes);
    if fdt::interrupt_cells_for(&blob, 7) != Some(3) {
        return TestResult::Fail("interrupt-cells via phandle 7");
    }
    if fdt::interrupt_cells_for(&blob, 99).is_some() {
        return TestResult::Fail("missing phandle returned Some");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_phandle_lookup);

fn smoke_fdt_interrupts_extended_multiple_domains() -> TestResult {
    let phandle_a = 7u32.to_be_bytes();
    let cells_a = 2u32.to_be_bytes();
    let phandle_b = 9u32.to_be_bytes();
    let cells_b = 1u32.to_be_bytes();
    let mut extended = Vec::new();
    for cell in [7u32, 10, 8, 9, 218] {
        extended.extend_from_slice(&cell.to_be_bytes());
    }
    let nodes = &[
        (
            "pic@1000",
            &[
                ("phandle", &phandle_a[..]),
                ("#interrupt-cells", &cells_a[..]),
                ("interrupt-controller", &[] as &[u8]),
            ][..],
        ),
        (
            "gic@2000",
            &[
                ("phandle", &phandle_b[..]),
                ("#interrupt-cells", &cells_b[..]),
                ("interrupt-controller", &[] as &[u8]),
            ][..],
        ),
        (
            "device@3000",
            &[("interrupts-extended", extended.as_slice())][..],
        ),
    ];
    let blob = build_blob(0, &[], &[], nodes);
    let mut hits = 0;
    fdt::walk_nodes(&blob, |path, props| {
        if path.last_segment() != "device@3000" {
            return;
        }
        fdt::for_each_interrupt(&blob, props, None, |parent, cells| {
            match hits {
                0 if parent == 7 && cells == [10, 8] => {}
                1 if parent == 9 && cells == [218] => {}
                _ => hits = 99,
            }
            hits += 1;
        });
    });
    if hits != 2 {
        return TestResult::Fail("interrupts-extended decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/fdt",
    smoke_fdt_interrupts_extended_multiple_domains
);

fn smoke_fdt_interrupts_extended_precedes_legacy() -> TestResult {
    let phandle = 3u32.to_be_bytes();
    let cells = 1u32.to_be_bytes();
    let mut extended = Vec::new();
    extended.extend_from_slice(&3u32.to_be_bytes());
    extended.extend_from_slice(&55u32.to_be_bytes());
    let legacy = 99u32.to_be_bytes();
    let nodes = &[
        (
            "intc",
            &[("phandle", &phandle[..]), ("#interrupt-cells", &cells[..])][..],
        ),
        (
            "device",
            &[
                ("interrupts-extended", extended.as_slice()),
                ("interrupts", &legacy[..]),
                ("interrupt-parent", &phandle[..]),
            ][..],
        ),
    ];
    let blob = build_blob(0, &[], &[], nodes);
    let mut value = 0;
    fdt::walk_nodes(&blob, |path, props| {
        if path.last_segment() == "device" {
            fdt::for_each_interrupt(&blob, props, None, |_parent, spec| value = spec[0]);
        }
    });
    if value != 55 {
        return TestResult::Fail("legacy interrupts overrode extended");
    }
    TestResult::Pass
}
kernel_test_in!(
    "firmware/fdt",
    smoke_fdt_interrupts_extended_precedes_legacy
);

fn smoke_fdt_aliases_and_stdout() -> TestResult {
    let nodes = &[
        ("aliases", &[("serial0", b"/uart@9000000\0" as &[u8])][..]),
        (
            "chosen",
            &[
                ("stdout-path", b"/uart@9000000:115200\0" as &[u8]),
                ("bootargs", b"console=ttyAMA0\0" as &[u8]),
            ][..],
        ),
    ];
    let blob = build_blob(0, &[], &[], nodes);
    let mut alias = [0u8; 32];
    let n = fdt::alias_path(&blob, "serial0", &mut alias);
    if n == 0 || &alias[..n] != b"/uart@9000000" {
        return TestResult::Fail("alias serial0 lookup");
    }
    let mut stdout = [0u8; 32];
    let m = fdt::chosen_stdout_path(&blob, &mut stdout);
    if m == 0 || &stdout[..m] != b"/uart@9000000:115200" {
        return TestResult::Fail("chosen stdout-path lookup");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_aliases_and_stdout);

fn smoke_fdt_status_filter() -> TestResult {
    let nodes = &[
        ("eth@1", &[("status", b"disabled\0" as &[u8])][..]),
        ("eth@2", &[("status", b"okay\0" as &[u8])][..]),
        ("eth@3", &[][..]),
    ];
    let blob = build_blob(0, &[], &[], nodes);
    let mut counts = [0u32; 3];
    fdt::walk_nodes(&blob, |path, props| {
        let st = fdt::node_status(props);
        let idx = match path.last_segment() {
            "eth@1" => 0,
            "eth@2" => 1,
            "eth@3" => 2,
            _ => return,
        };
        match st {
            fdt::Status::Disabled if idx == 0 => counts[0] += 1,
            fdt::Status::Okay if idx == 1 => counts[1] += 1,
            // No status property defaults to Okay.
            fdt::Status::Okay if idx == 2 => counts[2] += 1,
            _ => {}
        }
    });
    if counts != [1, 1, 1] {
        return TestResult::Fail("status decoder mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_status_filter);

fn smoke_fdt_typed_props() -> TestResult {
    let mut u32_buf = Vec::new();
    u32_buf.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    let mut u64_buf = Vec::new();
    u64_buf.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
    let nodes = &[(
        "dev",
        &[
            ("freq", u32_buf.as_slice()),
            ("size", u64_buf.as_slice()),
            ("name", b"hello\0" as &[u8]),
            ("compatible", b"a,one\0a,two\0a,three\0" as &[u8]),
        ][..],
    )];
    let blob = build_blob(0, &[], &[], nodes);
    let mut saw_u32 = None;
    let mut saw_u64 = None;
    let mut saw_str = None;
    let mut compat_hits = 0u32;
    fdt::walk_nodes(&blob, |path, props| {
        if path.last_segment() != "dev" {
            return;
        }
        saw_u32 = fdt::prop_u32(props, "freq");
        saw_u64 = fdt::prop_u64(props, "size");
        saw_str = fdt::prop_str(props, "name").map(|s| {
            // copy into a stack-buf so we can compare across the
            // closure boundary without lifetimes.
            let mut owned = [0u8; 16];
            let n = s.len().min(owned.len());
            owned[..n].copy_from_slice(&s.as_bytes()[..n]);
            (owned, n)
        });
        fdt::prop_string_list(props, "compatible", |_s| compat_hits += 1);
    });
    if saw_u32 != Some(0xDEAD_BEEF) {
        return TestResult::Fail("prop_u32");
    }
    if saw_u64 != Some(0x1122_3344_5566_7788) {
        return TestResult::Fail("prop_u64");
    }
    let (buf, n) = saw_str.expect("prop_str");
    if &buf[..n] != b"hello" {
        return TestResult::Fail("prop_str payload");
    }
    if compat_hits != 3 {
        return TestResult::Fail("compat string-list count");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_typed_props);

fn smoke_fdt_discover_round_trip() -> TestResult {
    // Build a blob, take a raw pointer, hand it to `discover`, get a
    // 'static slice back, parse the header again — round-trip check.
    let blob = build_blob(0, &[], &[], &[]);
    let phys = blob.as_ptr() as usize;
    let max = blob.len();
    // SAFETY: blob outlives this call; pointer is to a Vec we own.
    let recovered = unsafe { fdt::discover(phys, max) }.expect("discover");
    if recovered.len() != blob.len() || recovered.as_ptr() != blob.as_ptr() {
        return TestResult::Fail("discover did not return the same slice");
    }
    if fdt::parse_header(recovered).is_none() {
        return TestResult::Fail("recovered header invalid");
    }
    TestResult::Pass
}
kernel_test_in!("firmware/fdt", smoke_fdt_discover_round_trip);
