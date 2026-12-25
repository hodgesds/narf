//! Host-executed production-backend tests (#4157
//! acceptance): the synthetic fixture image set is decoded
//! through the real parsers/planners and resumed for real
//! through the fork/control-pipe/restorer-blob backend;
//! the resumed process prints its state digest. Tampered,
//! XSAVE-too-wide and cred-escalation images refuse with
//! no partial tree. A real `criu dump` fixture set remains
//! the named follow-on; this fixture is generated in code
//! to the pinned format (see `synthetic` module docs).
//!
//! Tests serialise on a mutex: they fork children that map
//! at the fixture's fixed addresses and place control fds
//! above the stdio sources, which must not race.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::Mutex;

use narf_criu_image::executor::{execute_journaled, ExecError};
use narf_criu_image::production::{
    dup_fd_at_least, host_caller_creds, host_caller_groups, host_supported_xstate_bv,
    host_xsave_components, ChildExit, ProductionBackend, StdioSource,
};
use narf_criu_image::restore::RestoreStep;
use narf_criu_image::synthetic::{decode_and_plan, generate, SyntheticParams};

static SERIAL: Mutex<()> = Mutex::new(());

struct Fixture {
    stdout_path: std::path::PathBuf,
    sources: Vec<StdioSource>,
    _stdin: std::fs::File,
    _stdout: std::fs::File,
    _stderr: std::fs::File,
}

fn fixture(name: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!("narf-criu-4157-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let stdout_path = dir.join("stdout");
    let stdin = std::fs::File::open("/dev/null").unwrap();
    let stdout = std::fs::File::create(&stdout_path).unwrap();
    let stderr = std::fs::File::create(dir.join("stderr")).unwrap();
    // Place sources clear of restored/temp/control space.
    let sources = vec![
        StdioSource {
            fd: 0,
            source_fd: dup_fd_at_least(stdin.as_raw_fd() as u32, 64).unwrap(),
        },
        StdioSource {
            fd: 1,
            source_fd: dup_fd_at_least(stdout.as_raw_fd() as u32, 65).unwrap(),
        },
        StdioSource {
            fd: 2,
            source_fd: dup_fd_at_least(stderr.as_raw_fd() as u32, 66).unwrap(),
        },
    ];
    Fixture {
        stdout_path,
        sources,
        _stdin: stdin,
        _stdout: stdout,
        _stderr: stderr,
    }
}

fn decode(
    params: &SyntheticParams,
    sources: Vec<StdioSource>,
) -> Result<
    (
        narf_criu_image::restore::RestorePlan,
        narf_criu_image::production::RestorePayload,
        String,
    ),
    narf_criu_image::production::ProductionError,
> {
    let images = generate(params);
    let expected = images.expected_output.clone();
    let (plan, payload) = decode_and_plan(
        &images,
        sources,
        host_caller_creds(),
        host_caller_groups(),
        host_supported_xstate_bv(),
        host_xsave_components(),
    )?;
    Ok((plan, payload, expected))
}

fn params() -> SyntheticParams {
    let caller = host_caller_creds();
    SyntheticParams::new(caller.uid, caller.gid)
}

#[test]
fn synthetic_fixture_resumes_and_prints_digest() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fx = fixture("resume");
    let (plan, payload, expected) = decode(&params(), fx.sources.clone()).unwrap();
    let mut backend = ProductionBackend::new(payload);
    let (journal, result) = execute_journaled(&plan, &mut backend);
    result.unwrap();
    assert!(journal.invariants_hold());
    assert!(journal.resumed);
    assert!(!journal.killed);
    assert_eq!(journal.completed.len(), plan.steps.len());
    assert_eq!(
        journal.completed.last(),
        Some(&RestoreStep::ResumeAtSavedRip)
    );
    let pid = backend.child_pid().expect("child pid");
    assert_ne!(pid as u32, plan.image_pid, "slice 1 renumbers");
    assert_eq!(backend.wait().unwrap(), ChildExit::Exited(0));
    let mut out = String::new();
    std::fs::File::open(&fx.stdout_path)
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(out, expected);
}

#[test]
fn tampered_page_prints_wrong_digest() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fx = fixture("tampered");
    let (_, _, honest) = decode(&params(), fx.sources.clone()).unwrap();
    let mut tampered = params();
    tampered.data_magic = Some(0xdead_beef_dead_beef);
    let (plan, payload, tampered_expected) = decode(&tampered, fx.sources.clone()).unwrap();
    assert_ne!(tampered_expected, honest);
    let mut backend = ProductionBackend::new(payload);
    let (_, result) = execute_journaled(&plan, &mut backend);
    result.unwrap();
    assert_eq!(backend.wait().unwrap(), ChildExit::Exited(0));
    let out = std::fs::read_to_string(&fx.stdout_path).unwrap();
    assert_eq!(out, tampered_expected);
    assert_ne!(out, honest, "digest must cover the data page");
}

#[test]
fn cred_escalation_and_xsave_too_wide_refuse_before_fork() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fx = fixture("refuse");
    // Cred escalation: image claims another uid.
    let mut escalation = params();
    escalation.cred_uid = Some(escalation.uid.wrapping_add(1));
    let err = decode(&escalation, fx.sources.clone()).unwrap_err();
    assert!(err.to_string().contains("creds"), "{err}");
    // XSAVE wider than any CPU: component bit 20 claimed.
    let mut wide = params();
    wide.xstate_bv = 0x3 | (1 << 20);
    let err = decode(&wide, fx.sources.clone()).unwrap_err();
    assert!(err.to_string().contains("XSAVE"), "{err}");
    // Bypass decode-time validation by mutating the payload
    // after planning: the backend's fork step must refuse
    // with no child and an untouched journal.
    let (plan, mut payload, _) = decode(&params(), fx.sources.clone()).unwrap();
    payload
        .core
        .thread_core
        .as_mut()
        .unwrap()
        .creds
        .as_mut()
        .unwrap()
        .uid = payload.caller.uid.wrapping_add(1);
    let mut backend = ProductionBackend::new(payload);
    let (journal, result) = execute_journaled(&plan, &mut backend);
    match result {
        Err(ExecError::Step { step, source }) => {
            assert_eq!(step, RestoreStep::ForkStoppedChild);
            assert!(source.to_string().contains("creds"), "{source}");
        }
        other => panic!("expected fork-step refusal, got {other:?}"),
    }
    assert!(journal.completed.is_empty());
    assert!(!journal.killed && !journal.resumed);
    assert_eq!(backend.child_pid(), None, "no partial tree");
}

#[test]
fn step_failure_kills_and_reaps_child() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fx = fixture("kill");
    let mut sources = fx.sources.clone();
    // Stdout source that is not open: install step fails in
    // the child, executor kills and reaps it.
    // A high fd that was open and is now closed.
    let closed = dup_fd_at_least(fx._stdout.as_raw_fd() as u32, 900).unwrap();
    // SAFETY: `closed` is a fresh dup owned by this test;
    // wrapping it in a File and dropping closes exactly it.
    drop(unsafe { std::fs::File::from_raw_fd(closed as i32) });
    sources[1].source_fd = closed;
    let (plan, payload, _) = decode(&params(), sources).unwrap();
    let mut backend = ProductionBackend::new(payload);
    let (journal, result) = execute_journaled(&plan, &mut backend);
    match result {
        Err(ExecError::Step { step, .. }) => {
            assert_eq!(
                step,
                RestoreStep::InstallStdio {
                    fd: 1,
                    fd_type: narf_criu_image::FdType::Reg
                }
            );
        }
        other => panic!("expected stdio step failure, got {other:?}"),
    }
    assert!(journal.invariants_hold());
    assert!(journal.killed);
    assert!(!journal.resumed);
    let pid = backend.child_pid().expect("child was forked");
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "killed child must be reaped, not left as a partial tree"
    );
}

#[test]
fn bound_udp_socket_restores_with_fixture() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let fx = fixture("socket");
    let (plan, payload, expected) = decode(&params(), fx.sources.clone()).unwrap();
    // Extend the fixture plan with a bound UDP socket at
    // fd 9, through the same seam wiring a real image set
    // uses; the child creates it at the exact fd before
    // signals/resume.
    let port = 39_000 + (std::process::id() % 1000);
    let sockets = narf_criu_image::sockets::SocketPlan {
        sockets: vec![narf_criu_image::sockets::PlannedSocket {
            fd: 9,
            id: 77,
            kind: narf_criu_image::sockets::PlannedSocketKind::UdpBound {
                family: narf_criu_image::sockets::AF_INET,
                addr: vec![0x0100_007f], // 127.0.0.1
                port,
                shutdown: 0,
            },
            sock_flags: 0,
            v6only: None,
        }],
    };
    let caller = host_caller_creds();
    let plan = narf_criu_image::restore::extend_with_mapped_files_sockets_and_seams(
        plan.clone(),
        plan.mapped_files.clone(),
        sockets,
        &[],
        narf_criu_image::restore_seams::CallerIds {
            uid: caller.uid,
            gid: caller.gid,
        },
    )
    .unwrap();
    let mut backend = ProductionBackend::new(payload);
    let (journal, result) = execute_journaled(&plan, &mut backend);
    result.unwrap();
    assert!(journal.resumed);
    assert_eq!(backend.wait().unwrap(), ChildExit::Exited(0));
    let out = std::fs::read_to_string(&fx.stdout_path).unwrap();
    assert_eq!(out, expected);
}
