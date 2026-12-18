//! Slice-1 restore-plan gate tests (#4054): the plan is complete and
//! ordered for exactly the single-static shape, and every other shape
//! refuses by name before any tree is built.

use narf_criu_image::restore::*;
use narf_criu_image::*;

fn inventory() -> Inventory {
    Inventory {
        img_version: IMG_VERSION_V1_1,
        fdinfo_per_id: true,
        ns_per_id: false,
        lsm_type: 0,
        dump_uptime: None,
        tcp_close: false,
    }
}

fn task(pid: u32, threads: Vec<u32>) -> PstreeEntry {
    PstreeEntry {
        pid,
        ppid: 1,
        pgid: pid,
        sid: pid,
        threads,
    }
}

fn fd(fd: u32, fd_type: FdType) -> FdinfoEntry {
    FdinfoEntry {
        id: fd + 10,
        flags: 0,
        fd_type,
        fd,
    }
}

fn plan(
    inv: &Inventory,
    pstree: &[PstreeEntry],
    fdinfo: &[FdinfoEntry],
) -> PlanResult<RestorePlan> {
    plan_single_static(&Slice1Image {
        inventory: inv,
        pstree,
        fdinfo,
        inet_by_id: &|_| None,
        ext_name_by_id: &|_| None,
    })
}

#[test]
fn single_static_stdio_plan_is_ordered() {
    let inv = inventory();
    let pstree = [task(4242, vec![4242])];
    // Deliberately unsorted: plan stdio/steps come out fd-ordered.
    let fdinfo = [fd(2, FdType::Tty), fd(0, FdType::Reg), fd(1, FdType::Reg)];
    let plan = plan(&inv, &pstree, &fdinfo).expect("slice-1 shape plans");
    assert_eq!(plan.image_pid, 4242);
    assert!(plan.pid_renumbered, "slice 1 renumbering is disclosed");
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
                fd_type: FdType::Reg
            },
            RestoreStep::InstallStdio {
                fd: 2,
                fd_type: FdType::Tty
            },
            RestoreStep::OpenMappedFiles,
            RestoreStep::MapVmas,
            RestoreStep::PopulatePages,
            RestoreStep::InstallSignals,
            RestoreStep::ResumeAtSavedRip,
        ]
    );
}

#[test]
fn no_stdio_is_still_a_plan() {
    let inv = inventory();
    let pstree = [task(7, vec![7])];
    let plan = plan(&inv, &pstree, &[]).expect("closed stdio plans");
    assert!(plan.stdio.is_empty());
}

#[test]
fn tree_shape_refusals_name_the_shape() {
    let inv = inventory();
    assert_eq!(plan(&inv, &[], &[]), Err(PlanRefusal::TaskCount { got: 0 }));
    let two = [task(7, vec![7]), task(8, vec![8])];
    assert_eq!(
        plan(&inv, &two, &[]),
        Err(PlanRefusal::TaskCount { got: 2 })
    );
    let dup = [task(7, vec![7]), task(7, vec![7])];
    assert_eq!(
        plan(&inv, &dup, &[]),
        Err(PlanRefusal::DuplicatePid { pid: 7 })
    );
    let threaded = [task(7, vec![7, 8])];
    assert_eq!(
        plan(&inv, &threaded, &[]),
        Err(PlanRefusal::ThreadCount { pid: 7, got: 2 })
    );
    let not_leader = [task(7, vec![9])];
    assert_eq!(
        plan(&inv, &not_leader, &[]),
        Err(PlanRefusal::ThreadNotLeader { pid: 7, tid: 9 })
    );
}

#[test]
fn fd_shape_refusals_name_the_fd() {
    let inv = inventory();
    let pstree = [task(7, vec![7])];
    let extra = [fd(0, FdType::Reg), fd(3, FdType::Pipe)];
    assert_eq!(
        plan(&inv, &pstree, &extra),
        Err(PlanRefusal::FdBeyondStdio {
            fd: 3,
            fd_type: FdType::Pipe
        })
    );
    let pipe_stdio = [fd(1, FdType::Pipe)];
    assert_eq!(
        plan(&inv, &pstree, &pipe_stdio),
        Err(PlanRefusal::StdioType {
            fd: 1,
            fd_type: FdType::Pipe
        })
    );
    let dup = [fd(1, FdType::Reg), fd(1, FdType::Tty)];
    assert_eq!(
        plan(&inv, &pstree, &dup),
        Err(PlanRefusal::DuplicateFd { fd: 1 })
    );
}

#[test]
fn named_fd_refusals_are_not_masked_by_shape() {
    // io_uring/GPU/device (EXT), BPF, and connected TCP refuse by name
    // even when the image is also outside the slice-1 shape.
    let inv = inventory();
    let pstree = [task(7, vec![7, 8])]; // also multi-threaded
    let ext = [fd(5, FdType::Ext)];
    let err = plan_single_static(&Slice1Image {
        inventory: &inv,
        pstree: &pstree,
        fdinfo: &ext,
        inet_by_id: &|_| None,
        ext_name_by_id: &|_| Some(String::from("io_uring ring")),
    })
    .unwrap_err();
    assert_eq!(
        err,
        PlanRefusal::Image(Refusal::UnsupportedFd {
            fd: 5,
            what: String::from("external/device fd (io_uring ring)"),
        })
    );

    let bpf = [fd(4, FdType::BpfMap)];
    assert!(matches!(
        plan(&inv, &[task(7, vec![7])], &bpf),
        Err(PlanRefusal::Image(Refusal::UnsupportedFd { fd: 4, .. }))
    ));

    let tcp = [fd(3, FdType::InetSk)];
    let head = InetSkHead {
        id: 13,
        family: 2,
        sock_type: 1,
        proto: IPPROTO_TCP,
        state: TCP_ESTABLISHED,
        src_port: 40000,
        dst_port: 443,
    };
    let err = plan_single_static(&Slice1Image {
        inventory: &inv,
        pstree: &[task(7, vec![7])],
        fdinfo: &tcp,
        inet_by_id: &|id| (id == 13).then_some(head),
        ext_name_by_id: &|_| None,
    })
    .unwrap_err();
    assert!(
        matches!(
            err,
            PlanRefusal::Image(Refusal::UnsupportedFd { fd: 3, .. })
        ),
        "connected TCP refuses by name, got {err:?}"
    );
}

#[test]
fn lsm_dump_refuses_rather_than_restoring_less_confined() {
    let mut inv = inventory();
    inv.lsm_type = 1;
    assert_eq!(
        plan(&inv, &[task(7, vec![7])], &[]),
        Err(PlanRefusal::LsmLabel { lsm_type: 1 })
    );
}

#[test]
fn thread_set_gate_names_corrupt_sets_and_orders_leader_first() {
    // Slice-3 prep: leader first, then ascending, whatever the
    // image order was.
    assert_eq!(
        validate_thread_set(&task(7, vec![9, 7, 8])).unwrap(),
        vec![7, 8, 9]
    );
    assert_eq!(
        validate_thread_set(&task(7, vec![7, 8, 8])),
        Err(PlanRefusal::DuplicateTid { pid: 7, tid: 8 })
    );
    assert_eq!(
        validate_thread_set(&task(7, vec![8, 9])),
        Err(PlanRefusal::ThreadNotLeader { pid: 7, tid: 8 })
    );
    assert_eq!(
        validate_thread_set(&task(7, vec![])),
        Err(PlanRefusal::ThreadCount { pid: 7, got: 0 })
    );
    // Through the slice-1 gate, a corrupt set is named corrupt
    // rather than masked as a thread-count refusal.
    let inv = inventory();
    let dup = [task(7, vec![7, 7])];
    assert_eq!(
        plan(&inv, &dup, &[]),
        Err(PlanRefusal::DuplicateTid { pid: 7, tid: 7 })
    );
}
