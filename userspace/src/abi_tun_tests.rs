// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/net/tun.c (tun_set_iff, tun_not_capable,
// tun_attach, __tun_detach, __tun_chr_ioctl).
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — `/dev/net/tun`: who may create a tun/tap
//! device or attach to one, in which network namespace, and how long it lives.

use crate::abi_test_support::*;

const TUNSETIFF: u64 = 0x4004_54ca;
const TUNSETPERSIST: u64 = 0x4004_54cb;
const TUNSETOWNER: u64 = 0x4004_54cc;
const TUNSETGROUP: u64 = 0x4004_54ce;
const TUNGETIFF: u64 = 0x8004_54d2;
const IFF_TUN: u16 = 0x0001;
const IFF_TAP: u16 = 0x0002;
const IFF_MULTI_QUEUE: u16 = 0x0100;
const IFF_NO_PI: u16 = 0x1000;
const IFF_TUN_EXCL: u16 = 0x8000;
const TUN: u16 = IFF_TUN | IFF_NO_PI;
const O_RDWR_NONBLOCK: u64 = 0o4002;
const EBADFD: i64 = -77;

fn sys(number: Syscall, args: SyscallArgs) -> i64 {
    call(number.raw(), args).unwrap_or(i64::MIN)
}

fn close(fd: u64) {
    let _ = sys(Syscall::Close, a0(fd));
}

fn open() -> Result<u64, &'static str> {
    match call_open(c"/dev/net/tun".as_ptr() as u64, O_RDWR_NONBLOCK) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("/dev/net/tun did not open"),
    }
}

fn ioctl(fd: u64, cmd: u64, arg: u64) -> i64 {
    sys(Syscall::Ioctl, a2(fd, cmd, arg))
}

/// `TUNSETIFF` of the device `name`.
fn set_iff(fd: u64, name: &str, flags: u16) -> i64 {
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name.as_bytes());
    ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
    ioctl(fd, TUNSETIFF, ifr.as_mut_ptr() as u64)
}

/// `TUNSETIFF` from a file of its own that is closed again.
fn try_iff(name: &str, flags: u16) -> Result<i64, &'static str> {
    let fd = open()?;
    let result = set_iff(fd, name, flags);
    close(fd);
    Ok(result)
}

fn exists(name: &str) -> bool {
    narf_net::iface::lookup(name).is_some()
}

/// The task as a user with no capability.
fn become_user(uid: u32, gid: u32) {
    crate::handlers::__test_set_fsids(FAKE_TASK, uid, gid);
    crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
}

fn become_root() {
    restore_ipc_privilege(FAKE_TASK);
}

/// No tun device before and after a case, and the hooks boot installs.
struct Devices;
impl Devices {
    fn none() -> Self {
        narf_net::tun_pi::__reset_for_test();
        narf_filesystem::devfs_misc::install_tun_hooks(narf_filesystem::devfs_misc::TunHooks {
            set_iff: |name, flags, caller| {
                narf_net::tun_pi::tun_set_iff(
                    name,
                    flags,
                    &narf_net::tun_pi::TunCaller {
                        net_ns_id: caller.net_ns_id,
                        net_admin: caller.net_admin,
                        euid: caller.euid,
                        in_egroup: caller.in_egroup,
                    },
                )
            },
            detach: narf_net::tun_pi::tun_detach,
            name: narf_net::tun_pi::tun_name,
            flags: narf_net::tun_pi::tun_flags,
            features: narf_net::tun_pi::TUN_GET_FEATURES,
            set_tx_filter: narf_net::tun_pi::tun_set_tx_filter,
            attach_filter: narf_net::tun_pi::tun_attach_filter,
            detach_filter: narf_net::tun_pi::tun_detach_filter,
            get_filter: narf_net::tun_pi::tun_get_filter,
            set_ebpf: |id, steering, program| {
                let program = match program {
                    Some(file) => Some(narf_bpf::socket_filter_from_file(&*file).ok_or(22)?),
                    None => None,
                };
                narf_net::tun_pi::tun_set_ebpf(id, steering, program)
            },
            read: narf_net::tun_pi::tun_read,
            write: narf_net::tun_pi::tun_write,
            set_persist: narf_net::tun_pi::tun_set_persist,
            set_owner_group: narf_net::tun_pi::tun_set_owner_group,
            readable: narf_net::tun_pi::tun_readable,
        });
        Self
    }
}
impl Drop for Devices {
    fn drop(&mut self) {
        narf_net::tun_pi::__reset_for_test();
    }
}

/// `tun_set_iff`: creating needs CAP_NET_ADMIN. `tun_not_capable`: a device
/// given to a user or group is attached to by them and by CAP_NET_ADMIN only,
/// and one given to nobody by anyone.
fn smoke_abi_tun_attach_needs_the_owner_or_net_admin() -> TestResult {
    with_setup(|| {
        let _devices = Devices::none();
        become_user(1000, 1000);
        if try_iff("abitun0", TUN)? != EPERM || try_iff("", TUN)? != EPERM || exists("abitun0") {
            return Err("creating a device without CAP_NET_ADMIN is not EPERM");
        }

        become_root();
        let fd = open()?;
        if set_iff(fd, "abitun0", TUN) != 0
            || ioctl(fd, TUNSETOWNER, u64::from(u32::MAX)) != EINVAL
            || ioctl(fd, TUNSETOWNER, 1000) != 0
            || ioctl(fd, TUNSETPERSIST, 1) != 0
        {
            return Err("root could not make a device for a user");
        }
        close(fd);
        let fd = open()?;
        if set_iff(fd, "abitun1", TUN) != 0
            || ioctl(fd, TUNSETGROUP, 3000) != 0
            || ioctl(fd, TUNSETPERSIST, 1) != 0
        {
            return Err("root could not make a device for a group");
        }
        close(fd);
        let fd = open()?;
        if set_iff(fd, "abitun2", TUN) != 0 || ioctl(fd, TUNSETPERSIST, 1) != 0 {
            return Err("root could not make a device for nobody");
        }
        close(fd);

        become_user(2000, 2000);
        if try_iff("abitun0", TUN)? != EPERM || try_iff("abitun1", TUN)? != EPERM {
            return Err("attaching to another user's device is not EPERM");
        }
        if try_iff("abitun2", TUN)? != 0 {
            return Err("a device given to nobody could not be attached to");
        }
        become_user(1000, 1000);
        if try_iff("abitun0", TUN)? != 0 {
            return Err("the owner could not attach to the device");
        }
        become_user(2000, 3000);
        if try_iff("abitun1", TUN)? != 0 {
            return Err("a member of the group could not attach to the device");
        }
        become_root();
        if try_iff("abitun0", TUN)? != 0 {
            return Err("CAP_NET_ADMIN could not attach to a user's device");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tun",
    smoke_abi_tun_attach_needs_the_owner_or_net_admin
);

/// `tun_attach`: a single-queue device has one file, a multi-queue one more;
/// a kind or queue mismatch is EINVAL, IFF_TUN_EXCL of a device that exists
/// EBUSY, a second TUNSETIFF of one file EEXIST, and a file without a device
/// EBADFD. `__tun_detach`: the device goes with its last file unless it is
/// persistent, and its packets with the file in either case.
fn smoke_abi_tun_attach_state_and_lifetime() -> TestResult {
    with_setup(|| {
        let _devices = Devices::none();
        let mut ifr = [0u8; 40];
        let mut buf = [0u8; 64];
        let read = |fd: u64, buf: &mut [u8]| {
            sys(
                Syscall::Read,
                a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
            )
        };

        let fd = open()?;
        if ioctl(fd, TUNGETIFF, ifr.as_mut_ptr() as u64) != EBADFD
            || ioctl(fd, TUNSETPERSIST, 1) != EBADFD
        {
            return Err("an ioctl on a file without a device is not EBADFD");
        }
        if set_iff(fd, "abitun%d", TUN) != 0
            || ioctl(fd, TUNGETIFF, ifr.as_mut_ptr() as u64) != 0
            || &ifr[..8] != b"abitun0\0"
        {
            return Err("a name template did not make its first device");
        }
        if set_iff(fd, "abitun1", TUN) != EEXIST {
            return Err("a second TUNSETIFF of a file is not EEXIST");
        }
        if try_iff("abitun0", TUN)? != EBUSY || try_iff("abitun0", TUN | IFF_TUN_EXCL)? != EBUSY {
            return Err("a second file on a single-queue device is not EBUSY");
        }
        if try_iff("abitun0", IFF_TAP | IFF_NO_PI)? != EINVAL
            || try_iff("abitun0", TUN | IFF_MULTI_QUEUE)? != EINVAL
        {
            return Err("attaching with another kind or queue mode is not EINVAL");
        }

        // What the stack sends, the attached file reads.
        let mut frame = [0u8; 34];
        frame[12] = 0x08;
        frame[14] = 0x45;
        let device = narf_net::iface::lookup("abitun0").ok_or("abitun0 is not registered")?;
        if device.tx_queue_len != 500 {
            return Err("tx_queue_len of a new device is not TUN_READQ_SIZE");
        }
        if device.xmit(&frame).is_err()
            || read(fd, &mut buf) != 20
            || buf[..20] != frame[14..]
            || read(fd, &mut buf) != EAGAIN
        {
            return Err("the attached file did not read the transmitted packet");
        }

        if device.xmit(&frame).is_err() || ioctl(fd, TUNSETPERSIST, 1) != 0 {
            return Err("the device refused a packet or TUNSETPERSIST");
        }
        close(fd);
        if !exists("abitun0") {
            return Err("a persistent device went with its file");
        }
        let fd = open()?;
        if set_iff(fd, "abitun0", TUN) != 0 || read(fd, &mut buf) != EAGAIN {
            return Err("a new file read a packet queued for the previous one");
        }
        if ioctl(fd, TUNSETPERSIST, 0) != 0 {
            return Err("TUNSETPERSIST(0) failed");
        }
        close(fd);
        if exists("abitun0") {
            return Err("a device outlived its last file");
        }

        let first = open()?;
        let second = open()?;
        let multi = TUN | IFF_MULTI_QUEUE;
        if set_iff(first, "abitun3", multi) != 0 || set_iff(second, "abitun3", multi) != 0 {
            return Err("a multi-queue device did not take two files");
        }
        close(first);
        if !exists("abitun3") {
            return Err("a device went before its last file");
        }
        close(second);
        if exists("abitun3") {
            return Err("a multi-queue device outlived its last file");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tun", smoke_abi_tun_attach_state_and_lifetime);

/// `TUNGETFEATURES`, the flags of `TUNGETIFF`, and the filters:
/// `TUNSETTXFILTER` returns how many addresses it compares, it and the classic
/// filter are for taps, and a program's fd is -1 for none, EBADF for no file
/// and EINVAL for one that is no socket filter.
fn smoke_abi_tun_features_and_filters() -> TestResult {
    const TUNGETFEATURES: u64 = 0x8004_54cf;
    const TUNSETTXFILTER: u64 = 0x4004_54d1;
    const TUNATTACHFILTER: u64 = 0x4010_54d5;
    const TUNDETACHFILTER: u64 = 0x4010_54d6;
    const TUNGETFILTER: u64 = 0x8010_54db;
    const TUNSETSTEERINGEBPF: u64 = 0x8004_54e0;
    const TUNSETFILTEREBPF: u64 = 0x8004_54e1;
    const IFF_BACKPRESSURE: u16 = 0x0080;
    const IFF_PERSIST: u16 = 0x0800;
    const EBADF: i64 = -9;
    with_setup(|| {
        let _devices = Devices::none();
        let tap = open()?;
        let mut features = 0u32;
        if ioctl(tap, TUNGETFEATURES, (&raw mut features) as u64) != 0
            || features & u32::from(IFF_BACKPRESSURE | IFF_TUN | IFF_TAP | IFF_NO_PI)
                != u32::from(IFF_BACKPRESSURE | IFF_TUN | IFF_TAP | IFF_NO_PI)
        {
            return Err("TUNGETFEATURES on a file without a device");
        }
        let flags = IFF_TAP | IFF_BACKPRESSURE;
        if set_iff(tap, "abitap0", flags) != 0 || ioctl(tap, TUNSETPERSIST, 1) != 0 {
            return Err("root could not make a tap");
        }
        let get_flags = |fd: u64| {
            let mut ifr = [0u8; 40];
            let result = ioctl(fd, TUNGETIFF, ifr.as_mut_ptr() as u64);
            (result == 0).then(|| u16::from_ne_bytes([ifr[16], ifr[17]]))
        };
        // Without a classic filter IFF_NOFILTER, the bit of IFF_NO_PI, is set.
        if get_flags(tap) != Some(flags | IFF_PERSIST | IFF_NO_PI) {
            return Err("the flags of TUNGETIFF");
        }

        let mut filter = [0u8; 16];
        filter[2..4].copy_from_slice(&2u16.to_ne_bytes());
        let at = filter.as_ptr() as u64;
        if ioctl(tap, TUNSETTXFILTER, at) != 2 {
            return Err("TUNSETTXFILTER does not return the addresses it compares");
        }
        // ret #-1
        let insns: [u8; 8] = [0x06, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        let mut fprog = [0u8; 16];
        fprog[8..].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
        let empty = ioctl(tap, TUNATTACHFILTER, fprog.as_ptr() as u64);
        fprog[..2].copy_from_slice(&1u16.to_ne_bytes());
        let taken = ioctl(tap, TUNATTACHFILTER, fprog.as_ptr() as u64);
        let mut back = [0u8; 16];
        if (empty, taken) != (EINVAL, 0)
            || ioctl(tap, TUNGETFILTER, back.as_mut_ptr() as u64) != 0
            || back != fprog
            || get_flags(tap) != Some(flags | IFF_PERSIST)
            || ioctl(tap, TUNDETACHFILTER, 0) != 0
            || get_flags(tap) != Some(flags | IFF_PERSIST | IFF_NO_PI)
        {
            return Err("TUNATTACHFILTER, TUNGETFILTER or TUNDETACHFILTER");
        }
        let tun = open()?;
        if set_iff(tun, "abitun0", TUN) != 0
            || ioctl(tun, TUNSETTXFILTER, at) != EINVAL
            || ioctl(tun, TUNATTACHFILTER, fprog.as_ptr() as u64) != EINVAL
            || ioctl(tun, TUNDETACHFILTER, 0) != EINVAL
        {
            return Err("a filter for taps was taken for a tun device");
        }
        for cmd in [TUNSETSTEERINGEBPF, TUNSETFILTEREBPF] {
            let set = |fd: i32| ioctl(tun, cmd, (&raw const fd) as u64);
            if (set(-1), set(1000), set(tap as i32)) != (0, EBADF, EINVAL) {
                return Err("a program that is none, no file, or no program");
            }
        }
        close(tun);
        close(tap);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tun", smoke_abi_tun_features_and_filters);

/// `sock_net(&tfile->sk)`: a file works in the network namespace it was opened
/// in, whoever uses it. The owner of a new namespace makes devices there and
/// reaches none of the initial one, and the namespace takes its devices along.
#[cfg(feature = "container")]
fn smoke_abi_tun_devices_belong_to_the_openers_net_namespace() -> TestResult {
    const CLONE_NEWUSER: u64 = 0x1000_0000;
    const CLONE_NEWNET: u64 = 0x4000_0000;
    with_setup(|| {
        use narf_net::iface::lookup_in;
        let _devices = Devices::none();
        let host = open()?;
        if set_iff(host, "abitun0", TUN) != 0 || ioctl(host, TUNSETPERSIST, 1) != 0 {
            return Err("root could not make a device");
        }
        close(host);
        let host = open()?;

        if sys(Syscall::Unshare, a0(CLONE_NEWUSER | CLONE_NEWNET)) != 0 {
            return Err("unshare(CLONE_NEWUSER | CLONE_NEWNET)");
        }
        let ns = crate::namespaces::current_net_ns(FAKE_TASK)
            .ok_or("no private network namespace")?
            .id();
        // The name is free here: the file has a new device, which ends with it.
        let before = narf_net::iface::dev_get_by_name(0, "abitun0").map(|dev| dev.uid);
        let fd = open()?;
        let made = set_iff(fd, "abitun0", TUN);
        let theirs = narf_net::iface::dev_get_by_name(ns, "abitun0").map(|dev| dev.uid);
        close(fd);
        if made != 0 || theirs.is_none() || theirs == before {
            return Err("a device of another network namespace was reached");
        }
        if narf_net::iface::dev_get_by_name(0, "abitun0").map(|dev| dev.uid) != before
            || narf_net::iface::dev_get_by_name(ns, "abitun0").is_some()
        {
            return Err("the end of a device touched the other one of its name");
        }
        if set_iff(host, "abitun1", TUN) != EPERM {
            return Err("a file of the initial namespace took the new one's authority");
        }
        close(host);

        let fd = open()?;
        if set_iff(fd, "abitun1", TUN) != 0 || ioctl(fd, TUNSETPERSIST, 1) != 0 {
            return Err("the namespace's owner could not make a device in it");
        }
        close(fd);
        if lookup_in(ns, "abitun1").is_none() || lookup_in(0, "abitun1").is_some() {
            return Err("the device is not in its file's network namespace");
        }
        crate::namespaces::__test_reset_all();
        if exists("abitun1") {
            return Err("a device outlived its network namespace");
        }
        if lookup_in(0, "abitun0").is_none() {
            return Err("a device of the initial namespace went with another one");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/tun",
    smoke_abi_tun_devices_belong_to_the_openers_net_namespace
);
