//! Fixture tests for pagemap/pages decode + population plan
//! (#4157 sub-slice).
//!
//! Synthetic images built to the upstream format
//! (`images/pagemap.proto`, `PE_*` bits from
//! `criu/include/pagemap.h` @ criu b4ebcc721708, the slice-0 pin):
//! field numbers are the real ones, payloads hand-encoded. Not yet
//! a real Linux `criu dump` fixture set — named remainder on #4157.

use narf_criu_image::mm_core::*;
use narf_criu_image::pagemap::*;
use narf_criu_image::*;

fn varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn fv(field: u32, v: u64, out: &mut Vec<u8>) {
    varint(u64::from(field) << 3, out);
    varint(v, out);
}

fn fb(field: u32, payload: &[u8], out: &mut Vec<u8>) {
    varint((u64::from(field) << 3) | 2, out);
    varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn image(kind: ImageKind, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&IMG_COMMON_MAGIC.to_le_bytes());
    out.extend_from_slice(&kind.magic().to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        out.extend_from_slice(entry);
    }
    out
}

const TEXT: u64 = 0x40_0000;
const HEAP: u64 = 0x50_0000;
const GUARD: u64 = 0x60_0000;
const VDSO: u64 = 0x7fff_ffff_0000;
const PAGE: u64 = 4096;

fn vma(start: u64, end: u64, prot: u32, flags: u32, status: u32, shmid: u64) -> Vec<u8> {
    let mut e = Vec::new();
    fv(1, start, &mut e);
    fv(2, end, &mut e);
    fv(3, 0, &mut e);
    fv(4, shmid, &mut e);
    fv(5, u64::from(prot), &mut e);
    fv(6, u64::from(flags), &mut e);
    fv(7, u64::from(status), &mut e);
    fv(8, 1, &mut e); // fd sint64 = -1 (zigzag)
    e
}

fn good_mm() -> MmEntry {
    let mut e = Vec::new();
    fv(1, TEXT, &mut e);
    fv(2, TEXT + 0x2000, &mut e);
    fv(3, HEAP, &mut e);
    fv(4, HEAP + 0x1000, &mut e);
    fv(5, HEAP + 0x2_0000, &mut e);
    fv(6, HEAP, &mut e);
    fv(7, HEAP + 0x1000, &mut e);
    fv(8, HEAP + 0x1_0000, &mut e);
    fv(9, HEAP + 0x1_0010, &mut e);
    fv(10, HEAP + 0x1_1000, &mut e);
    fv(11, HEAP + 0x1_1010, &mut e);
    fv(12, 7, &mut e);
    let mut auxv = Vec::new();
    for w in [6u64, 4096, 0, 0] {
        varint(w, &mut auxv);
    }
    fb(13, &auxv, &mut e);
    for v in [
        vma(
            TEXT,
            TEXT + 0x2000,
            PROT_READ | PROT_EXEC,
            MAP_PRIVATE,
            vma_status::REGULAR | vma_status::FILE_PRIVATE,
            7,
        ),
        vma(
            HEAP,
            HEAP + 0x1_0000,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            vma_status::REGULAR | vma_status::HEAP | vma_status::ANON_PRIVATE,
            0,
        ),
        vma(
            GUARD,
            GUARD + 0x1000,
            0,
            MAP_PRIVATE | MAP_ANONYMOUS,
            vma_status::REGULAR | vma_status::GUARD | vma_status::ANON_PRIVATE,
            0,
        ),
        vma(
            VDSO,
            VDSO + 0x2000,
            PROT_READ | PROT_EXEC,
            MAP_PRIVATE,
            vma_status::VDSO,
            0,
        ),
    ] {
        fb(14, &v, &mut e);
    }
    parse_mm(&image(ImageKind::Mm, &[e])).expect("mm parses")
}

fn head(pages_id: u32) -> Vec<u8> {
    let mut e = Vec::new();
    fv(1, u64::from(pages_id), &mut e);
    e
}

/// One pagemap_entry; `flags: None` omits the field (pre-flags image).
fn run(vaddr: u64, nr_pages: u64, flags: Option<u32>) -> Vec<u8> {
    let mut e = Vec::new();
    fv(1, vaddr, &mut e);
    fv(2, nr_pages, &mut e); // compat_nr_pages
    if let Some(flags) = flags {
        fv(4, u64::from(flags), &mut e);
    }
    fv(5, nr_pages, &mut e);
    e
}

fn pagemap(runs: Vec<Vec<u8>>) -> Pagemap {
    let mut entries = vec![head(3)];
    entries.extend(runs);
    parse_pagemap(&image(ImageKind::Pagemap, &entries)).expect("pagemap parses")
}

#[test]
fn present_runs_plan_with_exact_pages_accounting() {
    let pm = pagemap(vec![
        run(TEXT, 2, Some(PE_PRESENT)),
        run(HEAP, 4, None), // implied present
    ]);
    assert_eq!(pm.pages_id, 3);
    let plan = plan_population(&pm, &good_mm(), 6 * PAGE, PAGE).expect("plan");
    assert_eq!(plan.total_pages, 6);
    assert_eq!(plan.pages_bytes, 6 * PAGE);
    assert_eq!(
        plan.runs,
        vec![
            PageRun {
                vaddr: TEXT,
                nr_pages: 2,
                pages_offset: 0
            },
            PageRun {
                vaddr: HEAP,
                nr_pages: 4,
                pages_offset: 2 * PAGE
            },
        ]
    );
}

#[test]
fn payload_aligned_run_skips_padding() {
    // Present runs stride by whole pages, so the aligned run's
    // payload already starts on a boundary and no padding is due;
    // the plan must account exactly that (padding only arises
    // with compressed blocks, which refuse as unknown fields).
    let pm = pagemap(vec![
        run(TEXT, 1, Some(PE_PRESENT)),
        run(HEAP, 1, Some(PE_PRESENT | PE_PAYLOAD_ALIGNED)),
    ]);
    let plan = plan_population(&pm, &good_mm(), 2 * PAGE, PAGE).expect("plan");
    assert_eq!(plan.runs[1].pages_offset, PAGE);
    assert_eq!(plan.pages_bytes, 2 * PAGE);
}

#[test]
fn parent_and_lazy_refuse_by_name() {
    for (flags, name) in [(PE_PARENT, "PE_PARENT"), (PE_LAZY, "PE_LAZY")] {
        let pm = pagemap(vec![run(HEAP, 1, Some(flags))]);
        let err = plan_population(&pm, &good_mm(), 0, PAGE).unwrap_err();
        assert!(
            matches!(&err, Refusal::UnsupportedImage { what } if what.contains(name)),
            "{name}: {err}"
        );
    }
    // Legacy in_parent marker, even with an explicit present bit.
    let mut e = Vec::new();
    fv(1, HEAP, &mut e);
    fv(2, 1, &mut e);
    fv(3, 1, &mut e); // in_parent
    fv(4, u64::from(PE_PRESENT), &mut e);
    let pm = pagemap(vec![e]);
    let err = plan_population(&pm, &good_mm(), PAGE, PAGE).unwrap_err();
    assert!(
        matches!(&err, Refusal::UnsupportedImage { what } if what.contains("PE_PARENT")),
        "{err}"
    );
}

#[test]
fn unknown_flags_and_fields_refuse() {
    let entries = vec![head(3), run(HEAP, 1, Some(PE_PRESENT | (1 << 9)))];
    let err = parse_pagemap(&image(ImageKind::Pagemap, &entries)).unwrap_err();
    assert!(
        matches!(&err, Refusal::UnsupportedImage { what } if what.contains("unknown PE flags")),
        "{err}"
    );
    // Field 6 (compressed-page data) is outside the pinned subset.
    let mut e = run(HEAP, 1, Some(PE_PRESENT));
    fv(6, 123, &mut e);
    let entries = vec![head(3), e];
    let err = parse_pagemap(&image(ImageKind::Pagemap, &entries)).unwrap_err();
    assert_eq!(
        err,
        Refusal::UnknownField {
            message: "pagemap_entry",
            field: 6
        }
    );
}

#[test]
fn compat_and_nr_pages_must_agree() {
    let mut e = Vec::new();
    fv(1, HEAP, &mut e);
    fv(2, 2, &mut e); // compat
    fv(4, u64::from(PE_PRESENT), &mut e);
    fv(5, 3, &mut e); // nr_pages disagrees
    let err = parse_pagemap(&image(ImageKind::Pagemap, &[head(3), e])).unwrap_err();
    assert!(
        matches!(&err, Refusal::InvalidImage { what } if what.contains("disagrees")),
        "{err}"
    );
    // Zero compat placeholder with a real 64-bit count is accepted.
    let mut e = Vec::new();
    fv(1, HEAP, &mut e);
    fv(2, 0, &mut e);
    fv(4, u64::from(PE_PRESENT), &mut e);
    fv(5, 1, &mut e);
    let pm = pagemap(vec![e]);
    assert_eq!(pm.entries[0].nr_pages, 1);
}

#[test]
fn runs_outside_vmas_refuse() {
    for (vaddr, nr, why) in [
        (0x70_0000, 1, "outside every VMA"),
        (VDSO, 1, "kernel-provided"),
        (GUARD, 1, "PROT_NONE guard"),
        (HEAP + 0xf000, 2, "outside every VMA"), // straddles heap end
    ] {
        let pm = pagemap(vec![run(vaddr, nr, Some(PE_PRESENT))]);
        let err = plan_population(&pm, &good_mm(), nr * PAGE, PAGE).unwrap_err();
        assert!(
            matches!(&err, Refusal::InvalidImage { what } if what.contains(why)),
            "{vaddr:#x}: {err}"
        );
    }
}

#[test]
fn overlapping_and_unaligned_runs_refuse() {
    let pm = pagemap(vec![
        run(HEAP, 4, Some(PE_PRESENT)),
        run(HEAP + 2 * PAGE, 1, Some(PE_PRESENT)),
    ]);
    let err = plan_population(&pm, &good_mm(), 5 * PAGE, PAGE).unwrap_err();
    assert!(
        matches!(&err, Refusal::InvalidImage { what } if what.contains("overlaps")),
        "{err}"
    );
    let pm = pagemap(vec![run(HEAP + 8, 1, Some(PE_PRESENT))]);
    let err = plan_population(&pm, &good_mm(), PAGE, PAGE).unwrap_err();
    assert!(
        matches!(&err, Refusal::InvalidImage { what } if what.contains("not page-aligned")),
        "{err}"
    );
}

#[test]
fn pages_image_length_is_exact() {
    let pm = pagemap(vec![run(HEAP, 2, Some(PE_PRESENT))]);
    for len in [PAGE, 3 * PAGE] {
        let err = plan_population(&pm, &good_mm(), len, PAGE).unwrap_err();
        assert!(
            matches!(&err, Refusal::InvalidImage { what } if what.contains("pages image is")),
            "{len}: {err}"
        );
    }
}

#[test]
fn empty_pagemap_and_bad_page_size_refuse() {
    let err = parse_pagemap(&image(ImageKind::Pagemap, &[])).unwrap_err();
    assert_eq!(
        err,
        Refusal::EntryCount {
            message: "pagemap_head",
            got: 0
        }
    );
    let pm = pagemap(vec![]);
    let plan = plan_population(&pm, &good_mm(), 0, PAGE).expect("empty plan");
    assert_eq!(plan.total_pages, 0);
    let err = plan_population(&pm, &good_mm(), 0, 1000).unwrap_err();
    assert!(
        matches!(&err, Refusal::InvalidImage { what } if what.contains("page size")),
        "{err}"
    );
}
