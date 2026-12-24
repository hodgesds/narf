//! Executor wiring tests (#4157, #4261, #4262): the merged
//! mapped-file and socket plans attach to a slice-1 restore
//! plan in canonical step order, collisions and inconsistent
//! shared groups refuse before execution, and the executor
//! re-validates hand-built plans and keeps all-or-nothing
//! kill semantics across the new steps. Connected TCP never
//! reaches here — `plan_sockets` refused it by name (#4267).

use narf_criu_image::executor::*;
use narf_criu_image::mapped_files::*;
use narf_criu_image::restore::*;
use narf_criu_image::sockets::*;
use narf_criu_image::*;

fn base_plan() -> RestorePlan {
    let inventory = Inventory {
        img_version: IMG_VERSION_V1_1,
        fdinfo_per_id: true,
        ns_per_id: false,
        lsm_type: 0,
        dump_uptime: None,
        tcp_close: false,
    };
    let pstree = [PstreeEntry {
        pid: 4242,
        ppid: 1,
        pgid: 4242,
        sid: 4242,
        threads: vec![4242],
    }];
    let fdinfo = [
        FdinfoEntry {
            id: 10,
            flags: 0,
            fd_type: FdType::Reg,
            fd: 0,
        },
        FdinfoEntry {
            id: 11,
            flags: 0,
            fd_type: FdType::Tty,
            fd: 1,
        },
    ];
    plan_single_static(&Slice1Image {
        inventory: &inventory,
        pstree: &pstree,
        fdinfo: &fdinfo,
        inet_by_id: &|_| None,
        ext_name_by_id: &|_| None,
    })
    .expect("slice-1 shape plans")
}

/// One file mapped shared twice (one identity group), one
/// file-private VMA, one anon-private VMA.
fn mapped() -> MappedFilePlan {
    MappedFilePlan {
        vmas: vec![
            MappedVma {
                start: 0x1000,
                end: 0x2000,
                backing: VmaBacking::FileShared { file_id: 7 },
                path: Some("/srv/data.bin".into()),
                file_offset: 0,
                prot: 3,
                flags: 0,
                file_size: None,
                file_mode: None,
                build_id: Vec::new(),
            },
            MappedVma {
                start: 0x2000,
                end: 0x3000,
                backing: VmaBacking::FileShared { file_id: 7 },
                path: Some("/srv/data.bin".into()),
                file_offset: 0x1000,
                prot: 3,
                flags: 0,
                file_size: None,
                file_mode: None,
                build_id: Vec::new(),
            },
            MappedVma {
                start: 0x3000,
                end: 0x4000,
                backing: VmaBacking::FilePrivate { file_id: 8 },
                path: Some("/usr/lib/libx.so".into()),
                file_offset: 0,
                prot: 3,
                flags: 0,
                file_size: None,
                file_mode: None,
                build_id: Vec::new(),
            },
            MappedVma {
                start: 0x4000,
                end: 0x5000,
                backing: VmaBacking::AnonPrivate,
                path: None,
                file_offset: 0,
                prot: 3,
                flags: 0,
                file_size: None,
                file_mode: None,
                build_id: Vec::new(),
            },
        ],
        shared_groups: vec![SharedGroup {
            backing: VmaBacking::FileShared { file_id: 7 },
            vma_starts: vec![0x1000, 0x2000],
        }],
    }
}

fn sockets() -> SocketPlan {
    // Deliberately unsorted: wiring sorts by fd.
    SocketPlan {
        sockets: vec![
            PlannedSocket {
                fd: 9,
                id: 20,
                kind: PlannedSocketKind::UdpBound {
                    family: 2,
                    addr: vec![0],
                    port: 5353,
                    shutdown: 0,
                },
                sock_flags: 0,
                v6only: None,
            },
            PlannedSocket {
                fd: 5,
                id: 19,
                kind: PlannedSocketKind::TcpListener {
                    family: 2,
                    addr: vec![0],
                    port: 8080,
                    backlog: 128,
                    shutdown: 0,
                },
                sock_flags: 0,
                v6only: None,
            },
        ],
    }
}

fn extended() -> RestorePlan {
    extend_with_mapped_files_and_sockets(base_plan(), mapped(), sockets())
        .expect("consistent plans wire in")
}

#[derive(Default)]
struct Fake {
    calls: Vec<String>,
    fail_at: Option<usize>,
    kills: usize,
}

impl Fake {
    fn record(&mut self, name: String) -> core::result::Result<(), &'static str> {
        let index = self.calls.len();
        self.calls.push(name);
        if self.fail_at == Some(index) {
            Err("injected failure")
        } else {
            Ok(())
        }
    }
}

impl RestoreBackend for Fake {
    type Error = &'static str;
    fn fork_stopped_child(&mut self, _: &RestorePlan) -> core::result::Result<(), Self::Error> {
        self.record("fork".into())
    }
    fn install_stdio(&mut self, fd: u32, _: FdType) -> core::result::Result<(), Self::Error> {
        self.record(format!("stdio{fd}"))
    }
    fn open_mapped_files(&mut self, plan: &RestorePlan) -> core::result::Result<(), Self::Error> {
        // The seam sees the whole mapped plan: one group, so
        // file 7 is opened once for both shared VMAs.
        assert_eq!(plan.mapped_files.shared_groups.len(), 1);
        self.record("open".into())
    }
    fn map_vmas(&mut self, _: &RestorePlan) -> core::result::Result<(), Self::Error> {
        self.record("map".into())
    }
    fn populate_pages(&mut self, _: &RestorePlan) -> core::result::Result<(), Self::Error> {
        self.record("populate".into())
    }
    fn create_socket(&mut self, socket: &PlannedSocket) -> core::result::Result<(), Self::Error> {
        self.record(format!("socket{}", socket.fd))
    }
    fn install_signals(&mut self, _: &RestorePlan) -> core::result::Result<(), Self::Error> {
        self.record("signals".into())
    }
    fn resume_at_saved_rip(&mut self, _: &RestorePlan) -> core::result::Result<(), Self::Error> {
        self.record("resume".into())
    }
    fn kill_child(&mut self) {
        self.kills += 1;
    }
}

#[test]
fn wiring_orders_open_before_map_and_sockets_before_signals() {
    let plan = extended();
    assert_eq!(
        plan.steps,
        vec![
            RestoreStep::ForkStoppedChild,
            RestoreStep::InstallStdio {
                fd: 0,
                fd_type: FdType::Reg
            },
            RestoreStep::InstallStdio {
                fd: 1,
                fd_type: FdType::Tty
            },
            RestoreStep::OpenMappedFiles,
            RestoreStep::MapVmas,
            RestoreStep::PopulatePages,
            RestoreStep::CreateSocket { fd: 5 },
            RestoreStep::CreateSocket { fd: 9 },
            RestoreStep::InstallSignals,
            RestoreStep::ResumeAtSavedRip,
        ]
    );
    let mut fake = Fake::default();
    execute(&plan, &mut fake).unwrap();
    assert_eq!(
        fake.calls,
        [
            "fork", "stdio0", "stdio1", "open", "map", "populate", "socket5", "socket9", "signals",
            "resume"
        ]
    );
    assert_eq!(fake.kills, 0);
}

#[test]
fn failure_at_open_or_socket_step_kills_exactly_once() {
    let plan = extended();
    for fail_at in 0..plan.steps.len() {
        let mut fake = Fake {
            fail_at: Some(fail_at),
            ..Fake::default()
        };
        let err = execute(&plan, &mut fake).unwrap_err();
        assert_eq!(
            err,
            ExecError::Step {
                step: plan.steps[fail_at].clone(),
                source: "injected failure",
            },
            "fail_at {fail_at}"
        );
        assert_eq!(fake.kills, usize::from(fail_at > 0), "fail_at {fail_at}");
        if fail_at < plan.steps.len() - 1 {
            assert!(!fake.calls.contains(&"resume".to_string()));
        }
    }
}

#[test]
fn socket_fd_collisions_refuse_at_wiring() {
    // Onto a stdio fd.
    let mut bad = sockets();
    bad.sockets[0].fd = 1;
    assert_eq!(
        extend_with_mapped_files_and_sockets(base_plan(), mapped(), bad),
        Err(PlanRefusal::SocketFdCollision { fd: 1 })
    );
    // Duplicate socket fd.
    let mut dup = sockets();
    dup.sockets[0].fd = 5;
    assert_eq!(
        extend_with_mapped_files_and_sockets(base_plan(), mapped(), dup),
        Err(PlanRefusal::SocketFdCollision { fd: 5 })
    );
}

#[test]
fn inconsistent_mapped_plans_refuse_at_wiring() {
    // Shared VMA dropped from its group: it would be mapped
    // from a second object and silently stop sharing.
    let mut split = mapped();
    split.shared_groups[0].vma_starts.pop();
    assert!(matches!(
        extend_with_mapped_files_and_sockets(base_plan(), split, sockets()),
        Err(PlanRefusal::MappedPlanInconsistent { .. })
    ));
    // One file id, two paths: opening once maps the wrong
    // inode for one VMA.
    let mut two_paths = mapped();
    two_paths.vmas[1].path = Some("/srv/other.bin".into());
    assert!(matches!(
        extend_with_mapped_files_and_sockets(base_plan(), two_paths, sockets()),
        Err(PlanRefusal::MappedPlanInconsistent { .. })
    ));
    // File VMA with no path to open.
    let mut no_path = mapped();
    no_path.vmas[2].path = None;
    assert!(matches!(
        extend_with_mapped_files_and_sockets(base_plan(), no_path, sockets()),
        Err(PlanRefusal::MappedPlanInconsistent { .. })
    ));
}

#[test]
fn executor_revalidates_hand_built_plans_and_touches_nothing() {
    let mut cases = Vec::new();
    // Socket step for a socket the plan does not carry.
    let mut p = extended();
    p.sockets.sockets.pop();
    cases.push(p);
    // Sockets created before population (wrong order).
    let mut p = extended();
    p.steps.swap(5, 6);
    cases.push(p);
    // OpenMappedFiles dropped: mapping with nothing opened.
    let mut p = extended();
    p.steps.remove(3);
    cases.push(p);
    // Socket moved onto a stdio fd after wiring.
    let mut p = extended();
    p.sockets.sockets[0].fd = 0;
    p.steps[6] = RestoreStep::CreateSocket { fd: 0 };
    cases.push(p);
    // Shared group split after wiring.
    let mut p = extended();
    p.mapped_files.shared_groups.clear();
    cases.push(p);
    for case in &cases {
        let mut fake = Fake::default();
        assert!(
            matches!(execute(case, &mut fake), Err(ExecError::Malformed(_))),
            "{case:?}"
        );
        assert!(fake.calls.is_empty(), "{case:?}");
        assert_eq!(fake.kills, 0, "{case:?}");
    }
}

#[test]
fn seam_wiring_plans_ghost_unlinked_and_executor_revalidates() {
    use narf_criu_image::restore_seams::{CallerIds, SeamOp};
    // File 7 is deleted-but-open: its ghost image passes the
    // plan gate here and is materialised unlinked; the
    // recorded path is opened by no seam operation.
    let ghost = GhostFile {
        uid: 1000,
        gid: 1000,
        mode: 0o100600,
        ino: Some(42),
        size: Some(8192),
        symlnk_target: None,
        payload_len: 8192,
        payload: vec![0u8; 8192],
    };
    let caller = CallerIds {
        uid: 1000,
        gid: 1000,
    };
    let plan = extend_with_mapped_files_sockets_and_seams(
        base_plan(),
        mapped(),
        sockets(),
        &[(7, ghost.clone())],
        caller,
    )
    .expect("ghost seams wire in");
    assert!(plan
        .seams
        .iter()
        .any(|op| matches!(op, SeamOp::CreateUnlinkedGhost { file_id: 7, .. })));
    assert!(!plan.seams.iter().any(|op| matches!(
        op,
        SeamOp::OpenMappedFile { path, .. } if path == "/srv/data.bin"
    )));
    // Shared identity: both file-7 VMAs map from one temp fd.
    let ghost_fd = plan.seams.iter().find_map(|op| match op {
        SeamOp::CreateUnlinkedGhost { temp_fd, .. } => Some(*temp_fd),
        _ => None,
    });
    assert_eq!(
        plan.seams
            .iter()
            .filter(|op| matches!(op, SeamOp::MapVma { temp_fd, .. } if *temp_fd == ghost_fd))
            .count(),
        2
    );
    let (journal, result) = dry_run(&plan);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(journal.seam_ops, plan.seams.len());
    assert!(journal.invariants_hold());

    // Foreign-owned ghost refuses at the gate, by name.
    let mut foreign = ghost;
    foreign.uid = 0;
    assert!(matches!(
        extend_with_mapped_files_sockets_and_seams(
            base_plan(),
            mapped(),
            sockets(),
            &[(7, foreign)],
            caller,
        ),
        Err(PlanRefusal::SeamRefused { .. })
    ));

    // Hand-edited seam list (ghost reopened by path) is
    // refused by the executor before any backend call.
    let mut tampered = plan.clone();
    for op in &mut tampered.seams {
        if let SeamOp::CreateUnlinkedGhost {
            file_id, temp_fd, ..
        } = op
        {
            *op = SeamOp::OpenMappedFile {
                file_id: *file_id,
                temp_fd: *temp_fd,
                path: "/srv/data.bin".into(),
                shared: true,
            };
        }
    }
    let (journal, result) = dry_run(&tampered);
    assert!(matches!(
        result,
        Err(ExecError::Malformed(MalformedPlan::SeamMismatch(_)))
    ));
    assert_eq!(journal, ExecJournal::untouched());
}
