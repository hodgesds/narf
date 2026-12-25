//! Mapped-file + socket plan tests (#4261/#4262, remainder of
//! #4054). Synthetic fixtures to the upstream format (regfile /
//! ghost-file / sk-inet / sk-unix protos @ criu b4ebcc721708), not
//! a real `criu dump` capture — that fixture set is a follow-on
//! validation; resume acceptance is the synthetic fixture.

use narf_criu_image::mapped_files::*;
use narf_criu_image::mm_core::{
    vma_status, MmEntry, VmaEntry, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED,
};
use narf_criu_image::pagemap::{PageRun, PopulationPlan};
use narf_criu_image::sockets::*;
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

fn reg_entry(id: u32, name: &str, size: Option<u64>, ext: bool) -> Vec<u8> {
    let mut e = Vec::new();
    fv(1, u64::from(id), &mut e);
    fv(2, 0, &mut e); // flags
    fv(3, 0, &mut e); // pos
    fb(5, &[], &mut e); // fown
    fb(6, name.as_bytes(), &mut e);
    if let Some(size) = size {
        fv(8, size, &mut e);
    }
    if ext {
        fv(9, 1, &mut e);
    }
    e
}

fn vma(start: u64, status: u32, flags: u32, shmid: u64, pgoff: u64) -> VmaEntry {
    VmaEntry {
        start,
        end: start + 0x2000,
        pgoff,
        shmid,
        prot: 3,
        flags,
        status,
        fd: -1,
        madv: None,
        fdflags: None,
    }
}

fn mm(vmas: Vec<VmaEntry>) -> MmEntry {
    MmEntry {
        start_code: 0,
        end_code: 0,
        start_data: 0,
        end_data: 0,
        start_stack: 0,
        start_brk: 0,
        brk: 0,
        arg_start: 0,
        arg_end: 0,
        env_start: 0,
        env_end: 0,
        exe_file_id: 1,
        saved_auxv: Vec::new(),
        vmas,
        dumpable: None,
        thp_disabled: None,
    }
}

#[test]
fn mapped_plan_groups_shared_and_classifies_runs() {
    let regs = parse_reg_files(&image(
        ImageKind::RegFiles,
        &[
            reg_entry(7, "/lib/libc.so", Some(0x1_0000), false),
            reg_entry(9, "/tmp/shared.db", Some(0x8000), false),
        ],
    ))
    .expect("reg-files");
    let m = mm(vec![
        vma(0x1000, vma_status::FILE_PRIVATE, MAP_PRIVATE, 7, 0),
        vma(0x4000, vma_status::FILE_SHARED, MAP_SHARED, 9, 1),
        vma(0x8000, vma_status::FILE_SHARED, MAP_SHARED, 9, 0),
        vma(
            0xc000,
            vma_status::ANON_PRIVATE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            0,
            0,
        ),
    ]);
    let plan = plan_mapped_files(&m, &regs, &[]).expect("plan");
    assert_eq!(plan.vmas[0].backing, VmaBacking::FilePrivate { file_id: 7 });
    assert_eq!(plan.vmas[1].file_offset, 4096);
    // Same file id mapped shared twice = one identity group.
    assert_eq!(plan.shared_groups.len(), 1);
    assert_eq!(plan.shared_groups[0].vma_starts, vec![0x4000, 0x8000]);

    let population = PopulationPlan {
        pages_id: 1,
        page_size: 4096,
        runs: vec![
            PageRun {
                vaddr: 0x1000,
                nr_pages: 1,
                pages_offset: 0,
            },
            PageRun {
                vaddr: 0x4000,
                nr_pages: 1,
                pages_offset: 4096,
            },
            PageRun {
                vaddr: 0xc000,
                nr_pages: 1,
                pages_offset: 8192,
            },
        ],
        total_pages: 3,
        pages_bytes: 12288,
    };
    let runs = classify_population_runs(&plan, &population).expect("runs");
    assert_eq!(runs[0].kind, RunDispositionKind::CowOverlay);
    assert_eq!(runs[1].kind, RunDispositionKind::WriteThroughShared);
    assert_eq!(runs[2].kind, RunDispositionKind::AnonCopy);
}

#[test]
fn mapped_plan_refuses_mismatch_ghost_ext_and_missing() {
    let regs = parse_reg_files(&image(
        ImageKind::RegFiles,
        &[
            reg_entry(7, "/tmp/gone.db", Some(0x8000), false),
            reg_entry(8, "/ext/file", None, true),
        ],
    ))
    .expect("reg-files");
    // FILE_SHARED status with MAP_PRIVATE flags.
    let m = mm(vec![vma(
        0x1000,
        vma_status::FILE_SHARED,
        MAP_PRIVATE,
        7,
        0,
    )]);
    assert!(matches!(
        plan_mapped_files(&m, &regs, &[]),
        Err(Refusal::InvalidImage { .. })
    ));
    // Deleted-but-open (ghost) refuses by name, never path-reopens.
    let m = mm(vec![vma(
        0x1000,
        vma_status::FILE_PRIVATE,
        MAP_PRIVATE,
        7,
        0,
    )]);
    match plan_mapped_files(&m, &regs, &[7]) {
        Err(Refusal::UnsupportedImage { what }) => {
            assert!(what.contains("deleted-but-open"), "{what}");
        }
        other => panic!("expected ghost refusal, got {other:?}"),
    }
    // External file refuses by name.
    let m = mm(vec![vma(
        0x1000,
        vma_status::FILE_PRIVATE,
        MAP_PRIVATE,
        8,
        0,
    )]);
    assert!(matches!(
        plan_mapped_files(&m, &regs, &[]),
        Err(Refusal::UnsupportedImage { .. })
    ));
    // Unresolvable shmid and past-EOF mapping refuse.
    let m = mm(vec![vma(
        0x1000,
        vma_status::FILE_PRIVATE,
        MAP_PRIVATE,
        99,
        0,
    )]);
    assert!(plan_mapped_files(&m, &regs, &[]).is_err());
    let m = mm(vec![vma(
        0x1000,
        vma_status::FILE_PRIVATE,
        MAP_PRIVATE,
        7,
        8,
    )]);
    assert!(plan_mapped_files(&m, &regs, &[]).is_err());
}

#[test]
fn ghost_file_head_and_payload_accounted() {
    let mut entry = Vec::new();
    fv(1, 1000, &mut entry);
    fv(2, 1000, &mut entry);
    fv(3, 0o100600, &mut entry);
    fv(10, 5, &mut entry); // size
    let mut bytes = image(ImageKind::GhostFile, &[entry]);
    bytes.extend_from_slice(b"hello");
    let ghost = parse_ghost_file(&bytes).expect("ghost");
    assert_eq!(ghost.payload_len, 5);
    // Truncated payload refuses.
    bytes.pop();
    assert!(parse_ghost_file(&bytes).is_err());
}

fn inet_entry(id: u32, proto: u32, state: u32, src: u32, dst: u32) -> Vec<u8> {
    let mut e = Vec::new();
    fv(1, u64::from(id), &mut e);
    fv(2, u64::from(id + 100), &mut e); // ino
    fv(3, u64::from(AF_INET), &mut e);
    fv(
        4,
        u64::from(if proto == IPPROTO_TCP {
            SOCK_STREAM
        } else {
            SOCK_DGRAM
        }),
        &mut e,
    );
    fv(5, u64::from(proto), &mut e);
    fv(6, u64::from(state), &mut e);
    fv(7, u64::from(src), &mut e);
    fv(8, u64::from(dst), &mut e);
    fv(9, 0, &mut e); // flags
    fv(10, 128, &mut e); // backlog
    fv(11, 0x0100_007f, &mut e); // src_addr 127.0.0.1 word
    fb(13, &[], &mut e); // fown
    fb(14, &[], &mut e); // opts
    e
}

fn unix_entry(id: u32, state: u32, peer: u32, name: &[u8], deleted: bool) -> Vec<u8> {
    let mut e = Vec::new();
    fv(1, u64::from(id), &mut e);
    fv(2, u64::from(id + 200), &mut e);
    fv(3, u64::from(SOCK_STREAM), &mut e);
    fv(4, u64::from(state), &mut e);
    fv(5, 0, &mut e);
    fv(6, 0, &mut e);
    fv(7, 64, &mut e);
    fv(8, u64::from(peer), &mut e);
    fb(9, &[], &mut e);
    fb(10, &[], &mut e);
    fb(11, name, &mut e);
    if deleted {
        fv(15, 1, &mut e);
    }
    e
}

fn fd(fd: u32, id: u32, fd_type: FdType) -> FdinfoEntry {
    FdinfoEntry {
        id,
        flags: 0,
        fd_type,
        fd,
    }
}

#[test]
fn socket_plan_listening_udp_unix_and_refusals() {
    let inet = parse_inet_sk(&image(
        ImageKind::InetSk,
        &[
            inet_entry(1, IPPROTO_TCP, TCP_LISTEN, 8080, 0),
            inet_entry(2, IPPROTO_UDP, TCP_CLOSE, 5353, 0),
        ],
    ))
    .expect("inetsk");
    let unix = parse_unix_sk(&image(
        ImageKind::UnixSk,
        &[unix_entry(3, TCP_LISTEN, 0, b"/run/app.sock", false)],
    ))
    .expect("unixsk");
    let fds = [
        fd(3, 1, FdType::InetSk),
        fd(4, 2, FdType::InetSk),
        fd(5, 3, FdType::UnixSk),
        fd(6, 9, FdType::Reg),
    ];
    let plan = plan_sockets(&fds, &inet, &unix).expect("plan");
    assert_eq!(plan.sockets.len(), 3);
    assert!(matches!(
        plan.sockets[0].kind,
        PlannedSocketKind::TcpListener {
            port: 8080,
            backlog: 128,
            ..
        }
    ));
    assert!(matches!(
        plan.sockets[1].kind,
        PlannedSocketKind::UdpBound { port: 5353, .. }
    ));
    assert!(matches!(
        plan.sockets[2].kind,
        PlannedSocketKind::UnixListener { backlog: 64, .. }
    ));

    // Connected TCP refuses by name even with dst_port recorded 0.
    let inet = parse_inet_sk(&image(
        ImageKind::InetSk,
        &[inet_entry(1, IPPROTO_TCP, TCP_ESTABLISHED, 40000, 0)],
    ))
    .expect("inetsk");
    match plan_sockets(&[fd(3, 1, FdType::InetSk)], &inet, &[]) {
        Err(Refusal::UnsupportedImage { what }) => {
            assert!(what.contains("connected TCP"), "{what}");
        }
        other => panic!("expected connected-TCP refusal, got {other:?}"),
    }
    // Connected UDP and connected unix (peer in image) refuse.
    let inet = parse_inet_sk(&image(
        ImageKind::InetSk,
        &[inet_entry(1, IPPROTO_UDP, TCP_CLOSE, 40000, 53)],
    ))
    .expect("inetsk");
    assert!(plan_sockets(&[fd(3, 1, FdType::InetSk)], &inet, &[]).is_err());
    let unix = parse_unix_sk(&image(
        ImageKind::UnixSk,
        &[
            unix_entry(3, TCP_ESTABLISHED, 204, b"", false),
            unix_entry(4, TCP_ESTABLISHED, 203, b"", false),
        ],
    ))
    .expect("unixsk");
    assert!(plan_sockets(&[fd(3, 3, FdType::UnixSk)], &[], &unix).is_err());
    // Deleted pathname unix listener and missing entry refuse.
    let unix = parse_unix_sk(&image(
        ImageKind::UnixSk,
        &[unix_entry(3, TCP_LISTEN, 0, b"/run/gone.sock", true)],
    ))
    .expect("unixsk");
    assert!(plan_sockets(&[fd(3, 3, FdType::UnixSk)], &[], &unix).is_err());
    assert!(plan_sockets(&[fd(3, 42, FdType::InetSk)], &[], &[]).is_err());
}

#[test]
fn classify_fd_missing_inet_head_refuses() {
    let entry = fd(3, 1, FdType::InetSk);
    assert!(matches!(
        classify_fd(&entry, None, None),
        FdDisposition::Refuse(_)
    ));
}
