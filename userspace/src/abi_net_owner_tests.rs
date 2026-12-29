// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/sysctl_net.c (net_ctl_set_ownership,
// net_ctl_permissions), fs/proc/proc_sysctl.c (proc_sys_permission,
// proc_sys_call_handler, proc_sys_setattr),
// net/core/net-sysfs.c (xps_rxqs_store).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — whose the settings and files of a network
//! namespace are.

use alloc::format;
use alloc::sync::Arc;

use crate::abi_test_support::*;
use crate::handlers::{net_ns_capable, CAP_NET_ADMIN};
use crate::namespaces::{current_net_ns, current_user_ns, IdMapEntry, NetNamespace};

const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
/// The host's user and group id of the namespace's root.
const ID: u64 = 1000;
/// What an id without a mapping shows as.
const OVERFLOW_ID: u32 = 65_534;

/// Run `body` as root of a new user namespace, with a network namespace of its own.
pub(crate) fn as_root_of_a_namespace(
    body: impl FnOnce(Arc<NetNamespace>) -> Result<(), &'static str>,
) -> TestResult {
    with_setup(|| {
        if call(Syscall::Setresgid.raw(), a2(ID, ID, ID)) != Some(0) {
            return Err("cannot change the group");
        }
        drop_to_unprivileged_uid()?;
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER | CLONE_NEWNET)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER | CLONE_NEWNET) failed");
        }
        let root = || {
            alloc::vec![IdMapEntry {
                inner_start: 0,
                outer_start: ID as u32,
                count: 1,
            }]
        };
        let user = current_user_ns(FAKE_TASK);
        user.write_uid_map(root())
            .and_then(|()| user.write_gid_map(root()))
            .map_err(|()| "mapping the caller's ids failed")?;
        body(current_net_ns(FAKE_TASK).ok_or("no private network namespace")?)
    })
}

/// The user and group id that the caller sees `path` belong to.
fn owner(path: &str) -> Result<(u32, u32), &'static str> {
    let path = format!("{path}\0");
    let mut sb = [0u8; STAT_SIZE];
    if call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
        return Err("stat of a sysctl failed");
    }
    Ok((stat_uid(&sb), stat_gid(&sb)))
}

fn open_fd(path: &str, flags: u64) -> i64 {
    let path = format!("{path}\0");
    call_open(path.as_ptr() as u64, flags).unwrap_or(i64::MIN)
}

fn open(path: &str, flags: u64) -> i64 {
    let fd = open_fd(path, flags);
    if fd >= 0 {
        close(fd);
        return 0;
    }
    fd
}

fn close(fd: i64) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

/// Write `text` at the start of the file.
fn write(fd: i64, text: &[u8]) -> i64 {
    let _ = call(Syscall::Lseek.raw(), a2(fd as u64, 0, 0));
    let args = a2(fd as u64, text.as_ptr() as u64, text.len() as u64);
    call(Syscall::Write.raw(), args).unwrap_or(i64::MIN)
}

const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;

/// `net_ctl_set_ownership`, `net_ctl_permissions`, `test_perm`: below
/// `/proc/sys/net` all belongs to the namespace's root, whose CAP_NET_ADMIN and
/// not its id lets it write, at each write.
fn smoke_abi_net_sysctls_have_the_namespaces_root() -> TestResult {
    const OWN: &str = "/proc/sys/net/ipv4/ping_group_range";
    const MACHINE: &str = "/proc/sys/net/core/somaxconn";
    as_root_of_a_namespace(|net| {
        for path in [
            OWN,
            MACHINE,
            "/proc/sys/net/core",
            "/proc/sys/net/ipv4/conf",
        ] {
            if owner(path)? != (0, 0) {
                return Err("a sysctl of the namespace does not belong to its root");
            }
        }
        for path in ["/proc/sys/net", "/proc/sys/kernel/hostname", "/proc/sys"] {
            if owner(path)? != (OVERFLOW_ID, OVERFLOW_ID) {
                return Err("a sysctl of the host does not belong to the host's root");
            }
        }
        let opened = open_fd(OWN, O_WRONLY);
        if opened < 0 || write(opened, b"0 0\n") != 4 {
            return Err("the namespace's root cannot write a sysctl of its own");
        }
        let own = format!("{OWN}\0");
        if call(
            Syscall::Fchmodat.raw(),
            a2(AT_FDCWD, own.as_ptr() as u64, 0o666),
        ) != Some(EPERM)
        {
            return Err("chmod of a sysctl is not EPERM");
        }
        if !net_ns_capable(net.id(), CAP_NET_ADMIN) || net_ns_capable(0, CAP_NET_ADMIN) {
            return Err("CAP_NET_ADMIN is not over the caller's namespace alone");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let refused = write(opened, b"0 0\n");
        close(opened);
        if refused != EPERM || open(OWN, O_WRONLY) != EACCES || open(OWN, 0) != 0 {
            return Err("the owner of a sysctl writes it without CAP_NET_ADMIN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_net_sysctls_have_the_namespaces_root
);

/// The settings of a device, those of the namespace and what holds for the machine, each
/// written through a file that was opened in the namespace `net` after the caller has gone
/// back to the host's network namespace.
fn write_from_the_hosts_network(net: Arc<NetNamespace>, dev: &str) -> Result<(), &'static str> {
    use crate::namespaces::{initial_net_ns, install_held_ns, HeldNs};
    use narf_lib::sysctl::ipv4_conf::{all, Key};
    fn send(_: u64, _: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    let mac = [2, 0, 0, 0, 0x5d, 2];
    narf_net::iface::try_register_with_context(net.id(), dev, mac, 0, send, 0)
        .map_err(|_| "a device of the namespace")?;
    let of_device = format!("/proc/sys/net/ipv4/conf/{dev}/forwarding");
    let own = [
        of_device.as_str(),
        "/proc/sys/net/ipv4/conf/lo/forwarding",
        "/proc/sys/net/ipv4/conf/all/log_martians",
    ]
    .map(|path| open_fd(path, O_WRONLY));
    let shared = open_fd("/proc/sys/net/ipv4/udp_rmem_min", O_WRONLY);
    let hosts = all(0, Key::LogMartians);
    if !install_held_ns(
        FAKE_TASK,
        FAKE_TASK,
        &HeldNs::Net(initial_net_ns().clone()),
        0,
    ) {
        return Err("no way back to the host's network namespace");
    }
    let wrote = own.map(|fd| write(fd, b"5\n"));
    let refused = write(shared, b"4096\n");
    for fd in own.into_iter().chain([shared]) {
        close(fd);
    }
    if wrote != [2; 3] || all(net.id(), Key::LogMartians) != 5 {
        return Err("the file of a namespace does not stay with it");
    }
    if all(0, Key::LogMartians) != hosts || refused != EPERM {
        return Err("a file of a namespace changed what holds for the machine");
    }
    Ok(())
}

/// `net_ctl_header_lookup`: a file below `/proc/sys/net` stays with the network
/// namespace that it was opened in, wherever the caller is by now.
fn smoke_abi_net_sysctl_files_stay_with_their_namespace() -> TestResult {
    const DEV: &str = "ctlowner0";
    let result = as_root_of_a_namespace(|net| write_from_the_hosts_network(net, DEV));
    narf_net::iface::unregister(DEV);
    result
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_net_sysctl_files_stay_with_their_namespace
);

/// `sysctl_perm`: open(2), access(2) and each write go by the effective ids of who
/// calls, and by no other capability than CAP_NET_ADMIN below `net`.
fn smoke_abi_sysctls_ask_who_writes() -> TestResult {
    const HOSTS: &str = "/proc/sys/vm/swappiness";
    with_setup(|| {
        let mut value = [0u8; 16];
        let fd = open_fd(HOSTS, O_RDWR);
        let args = a2(fd as u64, value.as_mut_ptr() as u64, value.len() as u64);
        let len = call(Syscall::Read.raw(), args).unwrap_or(i64::MIN);
        if fd < 0 || len <= 0 {
            return Err("the host's root cannot read a sysctl");
        }
        let value = &value[..len as usize];
        let path = format!("{HOSTS}\0");
        let may_write = || call_access(path.as_ptr() as u64, 2);
        let own = write(fd, value) == len && may_write() == Some(0);
        // Another user, who has every capability.
        crate::handlers::__test_set_fsids(FAKE_TASK, 1000, 1000);
        let refused = (write(fd, value), open(HOSTS, O_WRONLY), may_write());
        let read = open(HOSTS, 0);
        crate::handlers::__test_set_fsids(FAKE_TASK, 0, 0);
        let again = write(fd, value) == len;
        close(fd);
        if !own || !again {
            return Err("the host's root cannot write a sysctl");
        }
        if refused != (EPERM, EACCES, Some(EACCES)) || read != 0 {
            return Err("a sysctl goes by something else than who calls");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_sysctls_ask_who_writes);

/// `net_ns_get_ownership` knows a namespace from before its first device until
/// after its last one, and by the maps as they are.
fn smoke_abi_net_namespace_owner_is_known_while_it_lasts() -> TestResult {
    use narf_filesystem::net_owner::root_of;
    let mut ended = 0;
    let result = as_root_of_a_namespace(|net| {
        ended = net.id();
        if root_of(net.id()) != (ID as u32, ID as u32) || root_of(0) != (0, 0) {
            return Err("the root of a network namespace is somebody else");
        }
        Ok(())
    });
    crate::namespaces::__test_reset_all();
    if result == TestResult::Pass && root_of(ended) != (0, 0) {
        return TestResult::Fail("a namespace that ended still has an owner");
    }
    result
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_net_namespace_owner_is_known_while_it_lasts
);

/// `xps_rxqs_store` asks for CAP_NET_ADMIN over the device's namespace, the other
/// two over the host.
fn smoke_abi_xps_rxqs_is_the_namespaces() -> TestResult {
    const DEV: &str = "xpsowner0";
    fn send(_: u64, _: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    let store = |attr: &str| crate::txq_files::tx_queue_store(DEV, 0, attr, b"0\n");
    let result = as_root_of_a_namespace(|net| {
        let mac = [2, 0, 0, 0, 0x5d, 1];
        narf_net::iface::try_register_with_context(net.id(), DEV, mac, 0, send, 0)
            .map_err(|_| "a device of the namespace")?;
        if store("xps_cpus") != Err(1) || store("tx_maxrate") != Err(1) {
            return Err("a queue setting of the host's was changed from a namespace");
        }
        if store("xps_rxqs") == Err(1) {
            return Err("the namespace's root cannot change xps_rxqs of its device");
        }
        Ok(())
    });
    narf_net::iface::unregister(DEV);
    result
}
kernel_test_in!("syscall_abi", smoke_abi_xps_rxqs_is_the_namespaces);
