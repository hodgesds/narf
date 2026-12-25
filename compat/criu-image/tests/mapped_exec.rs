//! Host-executed mapped-file execution tests (#4261): the
//! Linux-ABI backend really opens, identity-verifies, maps,
//! populates and unwinds in this process. Synthetic plans to
//! the pinned CRIU subset; synthetic-fixture resume acceptance
//! is covered by the production-backend tests, a real
//! `criu dump` fixture set is a follow-on validation.
//!
//! Tests serialise on a mutex: they place temp fds at fixed
//! planner numbers and map at fixed high addresses, which
//! must not race each other in one process.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::sync::Mutex;

use narf_criu_image::mapped_exec::{
    execute_mapped_files, LinuxMappedFileOs, MappedExecError, MappedFileOs,
};
use narf_criu_image::mapped_files::{GhostFile, MappedFilePlan, MappedVma, SharedGroup};
use narf_criu_image::mm_core::{PROT_READ, PROT_WRITE};
use narf_criu_image::pagemap::{PageRun, PopulationPlan};
use narf_criu_image::restore::{extend_with_mapped_files_sockets_and_seams, RestorePlan};
use narf_criu_image::restore_seams::CallerIds;
use narf_criu_image::sockets::{PlannedSocket, PlannedSocketKind, SocketPlan};
use narf_criu_image::{FdType, FdinfoEntry};

static SERIAL: Mutex<()> = Mutex::new(());

fn vma(
    start: u64,
    backing: narf_criu_image::mapped_files::VmaBacking,
    path: Option<String>,
    prot: u32,
    file_size: Option<u64>,
) -> MappedVma {
    MappedVma {
        start,
        end: start + 0x2000,
        backing,
        path,
        file_offset: 0,
        prot,
        flags: 0,
        file_size,
        file_mode: None,
        build_id: Vec::new(),
    }
}

fn base_plan(mapped: MappedFilePlan, ghosts: &[(u32, GhostFile)]) -> RestorePlan {
    use narf_criu_image::mapped_files::MappedFilePlan as Plan;
    let base = RestorePlan {
        image_pid: 7,
        image_pgid: 7,
        image_sid: 7,
        pid_renumbered: true,
        stdio: vec![FdinfoEntry {
            id: 1,
            flags: 0,
            fd_type: FdType::Reg,
            fd: 0,
        }],
        mapped_files: Plan {
            vmas: Vec::new(),
            shared_groups: Vec::new(),
        },
        sockets: SocketPlan {
            sockets: Vec::new(),
        },
        seams: Vec::new(),
        steps: Vec::new(),
    };
    // Socket fd 60 pushes planner temp fds to 61+, clear of
    // the test harness's own fds.
    let sockets = SocketPlan {
        sockets: vec![PlannedSocket {
            fd: 60,
            id: 11,
            kind: PlannedSocketKind::UdpUnbound {
                family: 2,
                shutdown: 0,
            },
            sock_flags: 0,
            v6only: None,
        }],
    };
    extend_with_mapped_files_sockets_and_seams(
        base,
        mapped,
        sockets,
        ghosts,
        CallerIds {
            uid: 1000,
            gid: 1000,
        },
    )
    .expect("seams plan")
}

fn ghost(payload: Vec<u8>) -> GhostFile {
    GhostFile {
        uid: 1000,
        gid: 1000,
        mode: 0o100600,
        ino: Some(42),
        size: Some(payload.len() as u64),
        symlnk_target: None,
        payload_len: payload.len() as u64,
        payload,
    }
}

fn population(runs: Vec<PageRun>) -> PopulationPlan {
    let total = runs.iter().map(|r| r.nr_pages).sum();
    PopulationPlan {
        pages_id: 1,
        page_size: 4096,
        pages_bytes: total * 4096,
        total_pages: total,
        runs,
    }
}

fn byte_at(addr: u64) -> u8 {
    // SAFETY: tests read only mappings the executor just made
    // (or a pre-existing mapping they made themselves).
    unsafe { core::ptr::read_volatile(addr as *const u8) }
}

fn maps_contain(addr: u64) -> Option<String> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    maps.lines()
        .find(|line| {
            let (range, _) = line.split_once(' ').unwrap();
            let (lo, hi) = range.split_once('-').unwrap();
            let lo = u64::from_str_radix(lo, 16).unwrap();
            let hi = u64::from_str_radix(hi, 16).unwrap();
            addr >= lo && addr < hi
        })
        .map(String::from)
}

#[test]
fn linux_backend_shared_private_ghost_anon_whole() {
    let _guard = SERIAL.lock().unwrap();
    use narf_criu_image::mapped_files::VmaBacking::*;
    let dir = std::env::temp_dir().join(format!("narf-4261-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let shared_path = dir.join("shared.db");
    let private_path = dir.join("libx.so");
    let ghost_path = dir.join("deleted.dat");
    std::fs::write(&shared_path, vec![0x11; 8192]).unwrap();
    let mut private_content = vec![0x22; 8192];
    private_content[4096] = 0x33;
    std::fs::write(&private_path, &private_content).unwrap();
    // A different inode now lives at the ghost's recorded
    // path: reopening it would map 0xee, materialising the
    // ghost maps the payload 0x5a and leaves this file alone.
    std::fs::write(&ghost_path, vec![0xee; 8192]).unwrap();

    let base = 0x6000_0000_0000u64;
    let (s1, s2, p1, g1, a1, a2, n1) = (
        base,
        base + 0x2_0000,
        base + 0x4_0000,
        base + 0x6_0000,
        base + 0x8_0000,
        base + 0xa_0000,
        base + 0xc_0000,
    );
    let mapped = MappedFilePlan {
        vmas: vec![
            vma(
                s1,
                FileShared { file_id: 7 },
                Some(shared_path.to_string_lossy().into_owned()),
                PROT_READ | PROT_WRITE,
                Some(8192),
            ),
            vma(
                s2,
                FileShared { file_id: 7 },
                Some(shared_path.to_string_lossy().into_owned()),
                PROT_READ | PROT_WRITE,
                Some(8192),
            ),
            vma(
                p1,
                FilePrivate { file_id: 8 },
                Some(private_path.to_string_lossy().into_owned()),
                PROT_READ,
                Some(8192),
            ),
            vma(
                g1,
                FileShared { file_id: 5 },
                Some(ghost_path.to_string_lossy().into_owned()),
                PROT_READ | PROT_WRITE,
                Some(8192),
            ),
            vma(
                a1,
                AnonShared { shmid: 9 },
                None,
                PROT_READ | PROT_WRITE,
                None,
            ),
            vma(
                a2,
                AnonShared { shmid: 9 },
                None,
                PROT_READ | PROT_WRITE,
                None,
            ),
            vma(n1, AnonPrivate, None, PROT_READ | PROT_WRITE, None),
        ],
        shared_groups: vec![
            SharedGroup {
                backing: FileShared { file_id: 7 },
                vma_starts: vec![s1, s2],
            },
            SharedGroup {
                backing: FileShared { file_id: 5 },
                vma_starts: vec![g1],
            },
            SharedGroup {
                backing: AnonShared { shmid: 9 },
                vma_starts: vec![a1, a2],
            },
        ],
    };
    let ghosts = [(5, ghost(vec![0x5a; 8192]))];
    let plan = base_plan(mapped, &ghosts);
    let runs = vec![
        PageRun {
            vaddr: s1,
            nr_pages: 1,
            pages_offset: 0,
        },
        PageRun {
            vaddr: p1,
            nr_pages: 1,
            pages_offset: 4096,
        },
        PageRun {
            vaddr: a1,
            nr_pages: 1,
            pages_offset: 8192,
        },
        PageRun {
            vaddr: n1,
            nr_pages: 1,
            pages_offset: 12288,
        },
    ];
    let mut pages = vec![0u8; 16384];
    pages[0] = 0xa1; // write-through shared
    pages[4096] = 0xb2; // COW overlay
    pages[8192] = 0xc3; // anon-shared copy
    pages[12288] = 0xd4; // anon-private copy

    let mut os = LinuxMappedFileOs;
    let (journal, result) =
        execute_mapped_files(&plan, &ghosts, &population(runs), &pages, &mut os);
    result.expect("mapped files execute on Linux");
    assert_eq!(journal.opened_files, [7, 8]);
    assert_eq!(journal.ghost_files, [5]);
    assert_eq!(journal.write_through_runs, 1);
    assert_eq!(journal.cow_overlay_runs, 1);
    assert_eq!(journal.anon_copy_runs, 2);
    assert_eq!(journal.synced_ranges, 1);

    // Shared identity + write-through: second mapping and
    // the file itself see the populated byte.
    assert_eq!(byte_at(s1), 0xa1);
    assert_eq!(byte_at(s2), 0xa1);
    assert_eq!(std::fs::read(&shared_path).unwrap()[0], 0xa1);
    // COW overlay: mapping sees it, clean page from file,
    // file itself unchanged; final prot is read-only.
    assert_eq!(byte_at(p1), 0xb2);
    assert_eq!(byte_at(p1 + 4096), 0x33);
    assert_eq!(std::fs::read(&private_path).unwrap()[0], 0x22);
    let line = maps_contain(p1).expect("private VMA mapped");
    assert!(line.contains(" r--"), "final prot read-only: {line}");
    // Ghost materialised unlinked: payload mapped, the file
    // now at the recorded path untouched.
    assert_eq!(byte_at(g1), 0x5a);
    assert_eq!(std::fs::read(&ghost_path).unwrap()[0], 0xee);
    // Anon-shared identity: both VMAs see the copy.
    assert_eq!(byte_at(a1), 0xc3);
    assert_eq!(byte_at(a2), 0xc3);
    assert_eq!(byte_at(n1), 0xd4);

    for addr in [s1, s2, p1, g1, a1, a2, n1] {
        os.unmap(addr, 0x2000);
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn linux_backend_truncated_file_refuses_and_unwinds() {
    let _guard = SERIAL.lock().unwrap();
    use narf_criu_image::mapped_files::VmaBacking::*;
    let dir = std::env::temp_dir().join(format!("narf-4261-trunc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("shrunk.db");
    std::fs::write(&path, vec![0x11; 4096]).unwrap();
    let addr = 0x6000_1000_0000u64;
    let mapped = MappedFilePlan {
        vmas: vec![vma(
            addr,
            FileShared { file_id: 7 },
            Some(path.to_string_lossy().into_owned()),
            PROT_READ | PROT_WRITE,
            Some(8192), // recorded size; file shrank since
        )],
        shared_groups: vec![SharedGroup {
            backing: FileShared { file_id: 7 },
            vma_starts: vec![addr],
        }],
    };
    let plan = base_plan(mapped, &[]);
    let mut os = LinuxMappedFileOs;
    let (journal, result) = execute_mapped_files(&plan, &[], &population(vec![]), &[], &mut os);
    assert!(
        matches!(result, Err(MappedExecError::Refused(_))),
        "{result:?}"
    );
    assert!(journal.unwound);
    assert!(journal.mapped_vmas.is_empty());
    assert!(maps_contain(addr).is_none(), "nothing left mapped");
    // Temp fd 61 was closed by the unwind.
    assert!(!std::path::Path::new("/proc/self/fd/61").exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn linux_backend_occupied_address_never_clobbered() {
    let _guard = SERIAL.lock().unwrap();
    use narf_criu_image::mapped_files::VmaBacking::*;
    let addr = 0x6000_2000_0000u64;
    let mut os = LinuxMappedFileOs;
    // Pre-existing mapping the executor must not replace.
    os.map_fixed(addr, 0x2000, PROT_READ | PROT_WRITE, false, 0, None, 0)
        .unwrap();
    os.copy_in(addr, &[0x77]).unwrap();
    let mapped = MappedFilePlan {
        vmas: vec![vma(addr, AnonPrivate, None, PROT_READ | PROT_WRITE, None)],
        shared_groups: Vec::new(),
    };
    let plan = base_plan(mapped, &[]);
    let (journal, result) = execute_mapped_files(&plan, &[], &population(vec![]), &[], &mut os);
    assert!(
        matches!(result, Err(MappedExecError::Os { .. })),
        "{result:?}"
    );
    assert!(journal.unwound);
    assert_eq!(byte_at(addr), 0x77, "existing mapping intact");
    os.unmap(addr, 0x2000);
}

#[test]
fn linux_backend_build_id_mismatch_refuses_before_mapping() {
    let _guard = SERIAL.lock().unwrap();
    use narf_criu_image::mapped_files::VmaBacking::*;
    let dir = std::env::temp_dir().join(format!("narf-4261-bid-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("liby.so");
    // Minimal ELF64 with a GNU build-id note (0xab * 20),
    // padded to one VMA of file.
    let mut elf = vec![0u8; 8192];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[64..68].copy_from_slice(&4u32.to_le_bytes());
    elf[72..80].copy_from_slice(&120u64.to_le_bytes());
    elf[96..104].copy_from_slice(&36u64.to_le_bytes());
    elf[120..124].copy_from_slice(&4u32.to_le_bytes());
    elf[124..128].copy_from_slice(&20u32.to_le_bytes());
    elf[128..132].copy_from_slice(&3u32.to_le_bytes());
    elf[132..136].copy_from_slice(b"GNU\0");
    elf[136..156].copy_from_slice(&[0xab; 20]);
    std::fs::write(&path, &elf).unwrap();

    let addr = 0x6000_3000_0000u64;
    let mut one = vma(
        addr,
        FilePrivate { file_id: 8 },
        Some(path.to_string_lossy().into_owned()),
        PROT_READ,
        Some(8192),
    );
    // Recorded build-id is a different library's.
    one.build_id = vec![0xcdcd_cdcd; 5];
    let plan = base_plan(
        MappedFilePlan {
            vmas: vec![one.clone()],
            shared_groups: Vec::new(),
        },
        &[],
    );
    let mut os = LinuxMappedFileOs;
    let (journal, result) = execute_mapped_files(&plan, &[], &population(vec![]), &[], &mut os);
    assert!(
        matches!(result, Err(MappedExecError::Refused(_))),
        "{result:?}"
    );
    assert!(journal.mapped_vmas.is_empty() && journal.unwound);
    assert!(maps_contain(addr).is_none());

    // The matching build-id maps.
    one.build_id = vec![0xabab_abab; 5];
    let plan = base_plan(
        MappedFilePlan {
            vmas: vec![one],
            shared_groups: Vec::new(),
        },
        &[],
    );
    let (_, result) = execute_mapped_files(&plan, &[], &population(vec![]), &[], &mut os);
    result.expect("matching build-id maps");
    assert_eq!(byte_at(addr), 0x7f);
    os.unmap(addr, 0x2000);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn linux_backend_anon_shared_offsets_share_one_object() {
    let _guard = SERIAL.lock().unwrap();
    use narf_criu_image::mapped_files::VmaBacking::*;
    let a1 = 0x6000_4000_0000u64;
    let a2 = a1 + 0x2_0000;
    let mut second = vma(
        a2,
        AnonShared { shmid: 9 },
        None,
        PROT_READ | PROT_WRITE,
        None,
    );
    second.file_offset = 4096; // window into the same object
    let mapped = MappedFilePlan {
        vmas: vec![
            vma(
                a1,
                AnonShared { shmid: 9 },
                None,
                PROT_READ | PROT_WRITE,
                None,
            ),
            second,
        ],
        shared_groups: vec![SharedGroup {
            backing: AnonShared { shmid: 9 },
            vma_starts: vec![a1, a2],
        }],
    };
    let plan = base_plan(mapped, &[]);
    let runs = vec![PageRun {
        vaddr: a1 + 4096,
        nr_pages: 1,
        pages_offset: 0,
    }];
    let mut pages = vec![0u8; 4096];
    pages[0] = 0xe5;
    let mut os = LinuxMappedFileOs;
    let (_, result) = execute_mapped_files(&plan, &[], &population(runs), &pages, &mut os);
    result.expect("anon-shared offsets execute");
    // a2 maps object offset 4096, where the copy landed.
    assert_eq!(byte_at(a2), 0xe5);
    assert_eq!(byte_at(a1 + 4096), 0xe5);
    os.unmap(a1, 0x2000);
    os.unmap(a2, 0x2000);
}
