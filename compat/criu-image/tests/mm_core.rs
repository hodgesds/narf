//! Fixture tests for mm/core decode + validation (#4157 sub-slice).
//!
//! Synthetic images built to the upstream format (images/{mm,vma,
//! core,core-x86,creds,sa}.proto @ criu b4ebcc721708, the slice-0
//! pin): field numbers are the real ones, payloads hand-encoded.
//! Not a real Linux `criu dump` fixture set — follow-on validation;
//! the resume acceptance fixture is generated in code.

use narf_criu_image::mm_core::*;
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
const STACK: u64 = 0x7fff_0000_0000;

fn vma(start: u64, end: u64, prot: u32, flags: u32, status: u32, shmid: u64) -> Vec<u8> {
    let mut e = Vec::new();
    fv(1, start, &mut e);
    fv(2, end, &mut e);
    fv(3, 0, &mut e); // pgoff
    fv(4, shmid, &mut e);
    fv(5, u64::from(prot), &mut e);
    fv(6, u64::from(flags), &mut e);
    fv(7, u64::from(status), &mut e);
    fv(8, 1, &mut e); // fd sint64 = -1 (zigzag)
    e
}

fn mm_entry(vmas: Vec<Vec<u8>>) -> Vec<u8> {
    let mut e = Vec::new();
    fv(1, TEXT, &mut e);
    fv(2, TEXT + 0x2000, &mut e);
    fv(3, HEAP, &mut e);
    fv(4, HEAP + 0x1000, &mut e);
    fv(5, STACK + 0x1_0000, &mut e);
    fv(6, HEAP, &mut e); // start_brk
    fv(7, HEAP + 0x1000, &mut e); // brk
    fv(8, STACK + 0xf000, &mut e);
    fv(9, STACK + 0xf010, &mut e);
    fv(10, STACK + 0xf100, &mut e);
    fv(11, STACK + 0xf110, &mut e);
    fv(12, 7, &mut e); // exe_file_id
                       // auxv: AT_PAGESZ=6 -> 4096, AT_NULL=0 -> 0, packed
    let mut auxv = Vec::new();
    for w in [6u64, 4096, 0, 0] {
        varint(w, &mut auxv);
    }
    fb(13, &auxv, &mut e);
    for v in vmas {
        fb(14, &v, &mut e);
    }
    e
}

fn good_vmas() -> Vec<Vec<u8>> {
    vec![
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
            STACK,
            STACK + 0x1_0000,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            vma_status::REGULAR | vma_status::STACK | vma_status::ANON_PRIVATE,
            0,
        ),
        // [vdso]: kernel-provided, carried marked special.
        vma(
            0x7fff_ffff_0000,
            0x7fff_ffff_2000,
            PROT_READ | PROT_EXEC,
            MAP_PRIVATE,
            vma_status::VDSO,
            0,
        ),
    ]
}

fn good_mm() -> MmEntry {
    parse_mm(&image(ImageKind::Mm, &[mm_entry(good_vmas())])).expect("mm parses")
}

fn gpregs(ip: u64, sp: u64) -> Vec<u8> {
    let mut e = Vec::new();
    for field in 1..=27u32 {
        let v = match field {
            17 => ip,
            20 => sp,
            22 => HEAP + 0x800, // fs_base
            _ => 0,
        };
        fv(field, v, &mut e);
    }
    e
}

fn fpregs(xstate_bv: Option<u64>) -> Vec<u8> {
    let mut e = Vec::new();
    for field in 1..=8u32 {
        fv(field, 0, &mut e);
    }
    if let Some(bv) = xstate_bv {
        let mut x = Vec::new();
        fv(1, bv, &mut x);
        fb(13, &x, &mut e);
    }
    e
}

fn creds(uid: u32, cap_eff_word0: u32) -> Vec<u8> {
    let mut e = Vec::new();
    for field in 1..=8u32 {
        fv(
            field,
            u64::from(if field % 2 == 1 { uid } else { 1000 }),
            &mut e,
        );
    }
    if cap_eff_word0 != 0 {
        fv(11, u64::from(cap_eff_word0), &mut e); // cap_eff unpacked
    }
    fv(13, 0, &mut e); // secbits
    e
}

fn core_entry(ip: u64, sp: u64, xstate_bv: Option<u64>, creds_entry: Option<Vec<u8>>) -> Vec<u8> {
    let mut ti = Vec::new();
    fv(1, HEAP + 0x900, &mut ti); // clear_tid_addr in heap VMA
    fb(2, &gpregs(ip, sp), &mut ti);
    fb(3, &fpregs(xstate_bv), &mut ti);

    let mut tc = Vec::new();
    fv(1, 1, &mut tc); // task_state
    fv(2, 0, &mut tc);
    fv(3, 0, &mut tc);
    fv(4, 0, &mut tc);
    fv(5, 0, &mut tc); // blk_sigset
    fb(6, b"static-hello", &mut tc);

    let mut thc = Vec::new();
    fv(1, HEAP + 0xa00, &mut thc); // futex_rla in heap VMA
    fv(2, 24, &mut thc);
    if let Some(c) = creds_entry {
        fb(10, &c, &mut thc);
    }

    let mut e = Vec::new();
    fv(1, u64::from(MARCH_X86_64), &mut e);
    fb(2, &ti, &mut e);
    fb(3, &tc, &mut e);
    fb(5, &thc, &mut e);
    e
}

fn good_core() -> CoreEntry {
    parse_core(&image(
        ImageKind::Core,
        &[core_entry(
            TEXT + 0x100,
            STACK + 0xf800,
            Some(0b11),
            Some(creds(1000, 0)),
        )],
    ))
    .expect("core parses")
}

fn caller() -> CallerCreds {
    CallerCreds {
        uid: 1000,
        gid: 1000,
        cap_eff: vec![],
    }
}

#[test]
fn mm_and_core_decode_and_cross_validate() {
    let mm = good_mm();
    assert_eq!(mm.exe_file_id, 7);
    assert_eq!(mm.saved_auxv, vec![(6, 4096), (0, 0)]);
    assert_eq!(mm.vmas.len(), 4);
    assert!(mm.vmas[3].is_kernel_provided());
    assert_eq!(mm.vmas[0].fd, -1);
    let core = good_core();
    assert_eq!(core.thread_info.gpregs.ip, TEXT + 0x100);
    assert_eq!(core.task_core.as_ref().unwrap().comm, "static-hello");
    validate_mm_core(&mm, &core, &caller(), 0b111).expect("pair validates");
}

#[test]
fn overlapping_or_unaligned_vmas_refuse() {
    let mut vmas = good_vmas();
    vmas[1] = vma(
        TEXT + 0x1000, // overlaps text, out of order vs heap slot
        HEAP + 0x1_0000,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        vma_status::REGULAR | vma_status::ANON_PRIVATE,
        0,
    );
    let err = parse_mm(&image(ImageKind::Mm, &[mm_entry(vmas)])).unwrap_err();
    assert!(err.to_string().contains("overlap"), "{err}");

    let mut vmas = good_vmas();
    vmas[1] = vma(
        HEAP + 1,
        HEAP + 0x1_0000,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        vma_status::REGULAR | vma_status::ANON_PRIVATE,
        0,
    );
    let err = parse_mm(&image(ImageKind::Mm, &[mm_entry(vmas)])).unwrap_err();
    assert!(err.to_string().contains("page-aligned"), "{err}");
}

#[test]
fn special_vmas_and_aio_refuse_named() {
    for (status, needle) in [
        (vma_status::REGULAR | vma_status::SYSVIPC, "SysV IPC"),
        (vma_status::REGULAR | vma_status::MEMFD, "memfd"),
        (vma_status::REGULAR | vma_status::EXT_PLUGIN, "plugin VMA"),
        (vma_status::REGULAR | vma_status::SHSTK, "shadow-stack"),
    ] {
        let mut vmas = good_vmas();
        vmas[1] = vma(
            HEAP,
            HEAP + 0x1_0000,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            status,
            0,
        );
        let err = parse_mm(&image(ImageKind::Mm, &[mm_entry(vmas)])).unwrap_err();
        assert!(err.to_string().contains(needle), "{needle}: {err}");
    }
    // AIO rings in mm_entry refuse by name.
    let mut e = mm_entry(good_vmas());
    let mut aio = Vec::new();
    fv(1, 1, &mut aio);
    fv(2, 16, &mut aio);
    fv(3, 4096, &mut aio);
    fb(16, &aio, &mut e);
    let err = parse_mm(&image(ImageKind::Mm, &[e])).unwrap_err();
    assert!(err.to_string().contains("AIO ring"), "{err}");
}

#[test]
fn rip_sp_outside_vmas_refuse() {
    let mm = good_mm();
    let bad_rip = parse_core(&image(
        ImageKind::Core,
        &[core_entry(HEAP + 0x100, STACK + 0xf800, None, None)],
    ))
    .unwrap();
    let err = validate_mm_core(&mm, &bad_rip, &caller(), u64::MAX).unwrap_err();
    assert!(err.to_string().contains("RIP"), "{err}");

    let bad_sp = parse_core(&image(
        ImageKind::Core,
        &[core_entry(TEXT + 0x100, TEXT + 0x1000, None, None)],
    ))
    .unwrap();
    let err = validate_mm_core(&mm, &bad_sp, &caller(), u64::MAX).unwrap_err();
    assert!(err.to_string().contains("SP"), "{err}");
}

#[test]
fn xsave_wider_than_cpu_refuses() {
    let mm = good_mm();
    // AVX512 opmask+zmm components (bits 5/6/7) on an x87+SSE+AVX CPU.
    let core = parse_core(&image(
        ImageKind::Core,
        &[core_entry(
            TEXT + 0x100,
            STACK + 0xf800,
            Some(0b1110_0111),
            None,
        )],
    ))
    .unwrap();
    let err = validate_mm_core(&mm, &core, &caller(), 0b111).unwrap_err();
    assert!(err.to_string().contains("XSAVE"), "{err}");
    validate_mm_core(&mm, &core, &caller(), 0b1110_0111).expect("wide-enough CPU passes");
}

#[test]
fn cred_escalation_refuses_caller_own_passes() {
    let mm = good_mm();
    let root = parse_core(&image(
        ImageKind::Core,
        &[core_entry(
            TEXT + 0x100,
            STACK + 0xf800,
            None,
            Some(creds(0, 0)),
        )],
    ))
    .unwrap();
    let err = validate_mm_core(&mm, &root, &caller(), u64::MAX).unwrap_err();
    assert!(err.to_string().contains("uid=0"), "{err}");

    // CAP_SYS_ADMIN (bit 21) effective, caller holds nothing.
    let capped = parse_core(&image(
        ImageKind::Core,
        &[core_entry(
            TEXT + 0x100,
            STACK + 0xf800,
            None,
            Some(creds(1000, 1 << 21)),
        )],
    ))
    .unwrap();
    let err = validate_mm_core(&mm, &capped, &caller(), u64::MAX).unwrap_err();
    assert!(err.to_string().contains("cap_eff"), "{err}");
    let privileged_caller = CallerCreds {
        cap_eff: vec![1 << 21],
        ..caller()
    };
    validate_mm_core(&mm, &capped, &privileged_caller, u64::MAX)
        .expect("caller holding the cap passes");
}

#[test]
fn non_x86_march_and_unknown_field_refuse_named() {
    // march = AARCH64 (3)
    let mut e = core_entry(TEXT + 0x100, STACK + 0xf800, None, None);
    e[1] = 3; // first field varint value
    let err = parse_core(&image(ImageKind::Core, &[e])).unwrap_err();
    assert!(err.to_string().contains("march=3"), "{err}");

    // Unknown field in mm_entry refuses (refuse-unknown).
    let mut e = mm_entry(good_vmas());
    fv(42, 1, &mut e);
    assert_eq!(
        parse_mm(&image(ImageKind::Mm, &[e])),
        Err(Refusal::UnknownField {
            message: "mm_entry",
            field: 42
        })
    );
}
