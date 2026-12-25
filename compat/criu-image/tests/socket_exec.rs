//! Host-executed socket execution tests (#4262): the
//! Linux-ABI backend really creates, binds, listens,
//! shutdowns and unwinds sockets in this process at the
//! recorded fd numbers. Synthetic plans to the pinned CRIU
//! subset; a real `criu dump` fixture resume is a follow-on, and
//! synthetic-fixture resume is covered by the production tests.
//!
//! Tests serialise on a mutex: they place sockets at fixed
//! recorded fd numbers, which must not race each other.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::io::{Read, Write};
use std::mem::ManuallyDrop;
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;

use narf_criu_image::mapped_files::MappedFilePlan;
use narf_criu_image::restore::{extend_with_mapped_files_sockets_and_seams, RestorePlan};
use narf_criu_image::restore_seams::CallerIds;
use narf_criu_image::socket_exec::{execute_sockets, LinuxSocketOs, SocketOs};
use narf_criu_image::sockets::{
    PlannedSocket, PlannedSocketKind, SocketPlan, AF_INET, AF_INET6, SOCK_CLOEXEC, SOCK_DGRAM,
    SOCK_NONBLOCK, SOCK_STREAM,
};
use narf_criu_image::{FdType, FdinfoEntry};

static SERIAL: Mutex<()> = Mutex::new(());

/// 127.0.0.1 as the recorded inetsk word.
const LOOPBACK4: u32 = 0x0100_007f;

fn free_port() -> u32 {
    u32::from(
        TcpListener::bind("127.0.0.1:0")
            .expect("bind ephemeral")
            .local_addr()
            .expect("local addr")
            .port(),
    )
}

fn plan(sockets: Vec<PlannedSocket>) -> RestorePlan {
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
        mapped_files: MappedFilePlan {
            vmas: Vec::new(),
            shared_groups: Vec::new(),
        },
        sockets: SocketPlan {
            sockets: Vec::new(),
        },
        seams: Vec::new(),
        steps: Vec::new(),
    };
    extend_with_mapped_files_sockets_and_seams(
        base,
        MappedFilePlan {
            vmas: Vec::new(),
            shared_groups: Vec::new(),
        },
        SocketPlan { sockets },
        &[],
        CallerIds {
            uid: 1000,
            gid: 1000,
        },
    )
    .expect("seams plan")
}

fn socket(fd: u32, id: u32, kind: PlannedSocketKind) -> PlannedSocket {
    PlannedSocket {
        fd,
        id,
        kind,
        sock_flags: 0,
        v6only: None,
    }
}

fn fd_open(fd: u32) -> bool {
    std::path::Path::new(&format!("/proc/self/fd/{fd}")).exists()
}

fn fd_flags(fd: u32) -> u32 {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).expect("fdinfo");
    let line = info
        .lines()
        .find(|l| l.starts_with("flags:"))
        .expect("flags line");
    u32::from_str_radix(line.trim_start_matches("flags:").trim(), 8).expect("octal flags")
}

fn close_all(os: &mut LinuxSocketOs, fds: &[u32]) {
    for fd in fds {
        os.close(*fd);
    }
}

#[test]
fn executes_every_plannable_kind_for_real() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tcp_port = free_port();
    let bound_port = free_port();
    let udp_port = free_port();
    let v6_port = free_port();
    let unix_path = std::env::temp_dir().join(format!("narf-4262-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&unix_path);
    let abstract_name = format!("\0narf-4262-{}", std::process::id()).into_bytes();

    let mut tcp = socket(
        70,
        1,
        PlannedSocketKind::TcpListener {
            family: AF_INET,
            addr: vec![LOOPBACK4],
            port: tcp_port,
            backlog: 16,
            shutdown: 0,
        },
    );
    tcp.sock_flags = SOCK_NONBLOCK | SOCK_CLOEXEC;
    let mut v6 = socket(
        78,
        9,
        PlannedSocketKind::TcpListener {
            family: AF_INET6,
            addr: vec![0, 0, 0, 0x0100_0000], // ::1
            port: v6_port,
            backlog: 16,
            shutdown: 0,
        },
    );
    v6.v6only = Some(true);
    let plan = plan(vec![
        tcp,
        socket(
            71,
            2,
            PlannedSocketKind::TcpBound {
                family: AF_INET,
                addr: vec![LOOPBACK4],
                port: bound_port,
                shutdown: 0,
            },
        ),
        socket(
            72,
            3,
            PlannedSocketKind::UdpBound {
                family: AF_INET,
                addr: vec![LOOPBACK4],
                port: udp_port,
                shutdown: 0,
            },
        ),
        socket(
            73,
            4,
            PlannedSocketKind::UdpUnbound {
                family: AF_INET,
                shutdown: 0,
            },
        ),
        socket(
            74,
            5,
            PlannedSocketKind::TcpUnconnected {
                family: AF_INET,
                shutdown: 0,
            },
        ),
        socket(
            75,
            6,
            PlannedSocketKind::UnixListener {
                sock_type: SOCK_STREAM,
                name: unix_path.as_os_str().as_encoded_bytes().to_vec(),
                backlog: 16,
                shutdown: 0,
            },
        ),
        socket(
            76,
            7,
            PlannedSocketKind::UnixBound {
                sock_type: SOCK_DGRAM,
                name: abstract_name,
                shutdown: 0,
            },
        ),
        socket(
            77,
            8,
            PlannedSocketKind::UnixBound {
                sock_type: SOCK_STREAM,
                name: Vec::new(),
                shutdown: 0,
            },
        ),
        v6,
    ]);

    let mut os = LinuxSocketOs;
    let (journal, result) = execute_sockets(&plan, &mut os);
    result.expect("all kinds execute");
    assert_eq!(journal.created, vec![70, 71, 72, 73, 74, 75, 76, 77, 78]);
    assert_eq!(journal.bound, vec![70, 71, 72, 75, 76, 78]);
    assert_eq!(journal.listening, vec![70, 75, 78]);
    assert!(!journal.unwound);

    // Recorded NONBLOCK/CLOEXEC really applied (fdinfo flags
    // are octal: O_NONBLOCK 04000, O_CLOEXEC 02000000).
    let flags = fd_flags(70);
    assert_ne!(flags & 0o4000, 0, "O_NONBLOCK set: {flags:o}");
    assert_ne!(flags & 0o2_000_000, 0, "O_CLOEXEC set: {flags:o}");

    // The TCP listener accepts a real connection.
    let mut client = TcpStream::connect(("127.0.0.1", tcp_port as u16)).expect("connect tcp");
    client.write_all(b"ping").expect("write");
    // SAFETY: fd 70 is the listener this test just restored;
    // ManuallyDrop keeps ownership with the executor journal.
    let listener = ManuallyDrop::new(unsafe { TcpListener::from_raw_fd(70) });
    listener.set_nonblocking(false).expect("blocking accept");
    let (mut accepted, _) = listener.accept().expect("accept");
    let mut buf = [0u8; 4];
    accepted.read_exact(&mut buf).expect("read");
    assert_eq!(&buf, b"ping");
    drop(accepted);
    drop(client);

    // The unix pathname listener accepts too, and its path
    // exists while bound.
    assert!(unix_path.exists());
    let mut uclient = UnixStream::connect(&unix_path).expect("connect unix");
    uclient.write_all(b"pong").expect("write unix");
    // SAFETY: fd 75 is the unix listener restored above.
    let ulistener = ManuallyDrop::new(unsafe { UnixListener::from_raw_fd(75) });
    ulistener.set_nonblocking(false).expect("blocking accept");
    let (mut uaccepted, _) = ulistener.accept().expect("accept unix");
    uaccepted.read_exact(&mut buf).expect("read unix");
    assert_eq!(&buf, b"pong");
    drop(uaccepted);
    drop(uclient);

    // The bound UDP socket is bound at the recorded endpoint
    // (read back through the backend; datagram delivery is
    // the kernel's, and some sandboxes refuse UDP sends).
    assert_eq!(
        os.sockname_inet(72).expect("udp sockname"),
        (AF_INET, vec![LOOPBACK4], udp_port)
    );
    assert_eq!(
        os.sockname_inet(78).expect("v6 sockname"),
        (AF_INET6, vec![0, 0, 0, 0x0100_0000], v6_port)
    );

    close_all(&mut os, &[70, 71, 72, 73, 74, 75, 76, 77, 78]);
    os.unlink_path(unix_path.as_os_str().as_encoded_bytes());
    assert!(!unix_path.exists());
}

#[test]
fn recorded_shutdown_applies() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let unix_path =
        std::env::temp_dir().join(format!("narf-4262-shut-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&unix_path);
    let plan = plan(vec![
        socket(
            70,
            1,
            PlannedSocketKind::TcpListener {
                family: AF_INET,
                addr: vec![LOOPBACK4],
                port: free_port(),
                backlog: 16,
                shutdown: 1, // READ
            },
        ),
        socket(
            71,
            2,
            PlannedSocketKind::UnixListener {
                sock_type: SOCK_STREAM,
                name: unix_path.as_os_str().as_encoded_bytes().to_vec(),
                backlog: 16,
                shutdown: 3, // BOTH
            },
        ),
    ]);
    let mut os = LinuxSocketOs;
    let (journal, result) = execute_sockets(&plan, &mut os);
    result.expect("shutdown executes");
    assert_eq!(journal.shutdown_applied, vec![70, 71]);
    close_all(&mut os, &[70, 71]);
    os.unlink_path(unix_path.as_os_str().as_encoded_bytes());
}

#[test]
fn bind_failure_unwinds_and_preserves_preexisting_path() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let unix_path =
        std::env::temp_dir().join(format!("narf-4262-clash-{}.sock", std::process::id()));
    std::fs::write(&unix_path, b"not a socket").expect("preexisting file");
    let plan = plan(vec![
        socket(
            70,
            1,
            PlannedSocketKind::TcpListener {
                family: AF_INET,
                addr: vec![LOOPBACK4],
                port: free_port(),
                backlog: 16,
                shutdown: 0,
            },
        ),
        socket(
            71,
            2,
            PlannedSocketKind::UnixListener {
                sock_type: SOCK_STREAM,
                name: unix_path.as_os_str().as_encoded_bytes().to_vec(),
                backlog: 16,
                shutdown: 0,
            },
        ),
    ]);
    let mut os = LinuxSocketOs;
    let (journal, result) = execute_sockets(&plan, &mut os);
    let err = result.expect_err("bind clash fails");
    assert!(
        format!("{err}").contains("bind"),
        "bind named in error: {err}"
    );
    assert!(journal.unwound);
    assert_eq!(journal.created, vec![70, 71]);
    assert_eq!(journal.bound, vec![70]);
    // Everything created is closed again...
    assert!(!fd_open(70), "tcp listener unwound");
    assert!(!fd_open(71), "unix socket unwound");
    // ...and the pre-existing path was never unlinked.
    assert_eq!(
        std::fs::read(&unix_path).expect("file survives"),
        b"not a socket"
    );
    let _ = std::fs::remove_file(&unix_path);
}

#[test]
fn occupied_target_fd_refuses_without_clobbering() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let plan = plan(vec![socket(
        72,
        3,
        PlannedSocketKind::UdpUnbound {
            family: AF_INET,
            shutdown: 0,
        },
    )]);
    let mut os = LinuxSocketOs;
    let (_, first) = execute_sockets(&plan, &mut os);
    first.expect("first restore creates fd 72");
    assert!(fd_open(72));
    // A second restore onto the occupied fd refuses at
    // create and leaves the occupant untouched.
    let (journal, second) = execute_sockets(&plan, &mut os);
    let err = second.expect_err("occupied fd refuses");
    assert!(format!("{err}").contains("create"), "create named: {err}");
    assert!(journal.created.is_empty());
    assert!(!journal.unwound);
    assert!(fd_open(72), "occupant survives");
    os.close(72);
    assert!(!fd_open(72));
}
