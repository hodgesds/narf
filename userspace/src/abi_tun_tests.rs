// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/net/tun.c (tun_set_iff, tun_not_capable,
// tun_attach, __tun_detach, __tun_chr_ioctl, set_offload, tun_get_user,
// tun_chr_poll) and drivers/net/tun_vnet.h (tun_vnet_ioctl).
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
                        init_net_admin: caller.init_net_admin,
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
            read: narf_net::tun_pi::tun_recv,
            write: narf_net::tun_pi::tun_write_parts,
            max_write: narf_net::tun_pi::TUN_MAX_WRITE,
            set_persist: narf_net::tun_pi::tun_set_persist,
            set_owner_group: narf_net::tun_pi::tun_set_owner_group,
            poll: narf_net::tun_pi::tun_poll,
            set_queue: narf_net::tun_pi::tun_set_queue,
            set_carrier: narf_net::tun_pi::tun_set_carrier,
            set_offload: narf_net::tun_pi::tun_set_offload,
            get_vnet: narf_net::tun_pi::tun_get_vnet,
            set_vnet: narf_net::tun_pi::tun_set_vnet,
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

/// `TUNGETFEATURES` lists what `TUNSETIFF` takes; `TUNSETOFFLOAD`,
/// `TUNSETCARRIER`, `TUNSETQUEUE` and the header's requests take their arguments
/// as Linux does; and `IFF_NAPI_FRAGS` needs CAP_NET_ADMIN.
fn smoke_abi_tun_header_offload_carrier_and_queue() -> TestResult {
    const TUNGETFEATURES: u64 = 0x8004_54cf;
    const TUNSETOFFLOAD: u64 = 0x4004_54d0;
    const TUNGETVNETHDRSZ: u64 = 0x8004_54d7;
    const TUNSETVNETHDRSZ: u64 = 0x4004_54d8;
    const TUNSETQUEUE: u64 = 0x4004_54d9;
    const TUNSETVNETLE: u64 = 0x4004_54dc;
    const TUNGETVNETLE: u64 = 0x8004_54dd;
    const TUNSETVNETBE: u64 = 0x4004_54de;
    const TUNGETVNETBE: u64 = 0x8004_54df;
    const TUNSETCARRIER: u64 = 0x4004_54e2;
    const IFF_NAPI: u16 = 0x0010;
    const IFF_NAPI_FRAGS: u16 = 0x0020;
    const IFF_NO_CARRIER: u16 = 0x0040;
    const IFF_ATTACH_QUEUE: u16 = 0x0200;
    const IFF_DETACH_QUEUE: u16 = 0x0400;
    const IFF_VNET_HDR: u16 = 0x4000;
    with_setup(|| {
        let _devices = Devices::none();
        let set = |fd: u64, cmd: u64, value: i32| ioctl(fd, cmd, (&raw const value) as u64);
        let get = |fd: u64, cmd: u64| {
            let mut value = i32::MIN;
            let result = ioctl(fd, cmd, (&raw mut value) as u64);
            (result, value)
        };
        let set_queue = |fd: u64, flags: u16| {
            let mut ifr = [0u8; 40];
            ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
            ioctl(fd, TUNSETQUEUE, ifr.as_ptr() as u64)
        };

        let tap = open()?;
        // IFF_TUN | IFF_TAP | IFF_NAPI | IFF_NAPI_FRAGS | IFF_NO_CARRIER |
        // IFF_BACKPRESSURE | IFF_MULTI_QUEUE | IFF_NO_PI | IFF_ONE_QUEUE |
        // IFF_VNET_HDR
        if get(tap, TUNGETFEATURES) != (0, 0x71f3) {
            return Err("TUNGETFEATURES");
        }
        if set(tap, TUNSETVNETHDRSZ, 12) != EBADFD
            || get(tap, TUNGETVNETLE).0 != EBADFD
            || ioctl(tap, TUNSETOFFLOAD, 1) != EBADFD
            || set(tap, TUNSETCARRIER, 1) != EBADFD
            || ioctl(tap, 0x4004_54ff, 0) != EBADFD
            || set_queue(tap, IFF_DETACH_QUEUE) != EINVAL
        {
            return Err("a request on a file without a device");
        }
        let flags = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR | IFF_MULTI_QUEUE | IFF_NO_CARRIER;
        if set_iff(tap, "abivnet0", flags) != 0 {
            return Err("IFF_VNET_HDR with IFF_NO_CARRIER");
        }
        let device = || narf_net::iface::lookup("abivnet0");
        if get(tap, TUNGETVNETHDRSZ) != (0, 10)
            || set(tap, TUNSETVNETHDRSZ, 9) != EINVAL
            || set(tap, TUNSETVNETHDRSZ, -1) != EINVAL
            || set(tap, TUNSETVNETHDRSZ, 12) != 0
            || get(tap, TUNGETVNETHDRSZ) != (0, 12)
        {
            return Err("TUNSETVNETHDRSZ");
        }
        for (set_cmd, get_cmd) in [(TUNSETVNETLE, TUNGETVNETLE), (TUNSETVNETBE, TUNGETVNETBE)] {
            if get(tap, get_cmd) != (0, 0)
                || set(tap, set_cmd, 7) != 0
                || get(tap, get_cmd) != (0, 1)
                || set(tap, set_cmd, 0) != 0
                || get(tap, get_cmd) != (0, 0)
            {
                return Err("the byte order of the header");
            }
        }
        // TUN_F_CSUM | TUN_F_TSO4, and TUN_F_TSO4 alone.
        if ioctl(tap, TUNSETOFFLOAD, 3) != 0
            || !device().is_some_and(|dev| dev.offloads.tx_checksum)
            || ioctl(tap, TUNSETOFFLOAD, 2) != EINVAL
            || ioctl(tap, 0x4004_54ff, 0) != EINVAL
        {
            return Err("TUNSETOFFLOAD, or a request that is none");
        }
        let carrier = || device().map(|dev| dev.carrier);
        if carrier() != Some(false)
            || set(tap, TUNSETCARRIER, 1) != 0
            || carrier() != Some(true)
            || set(tap, TUNSETCARRIER, 0) != 0
            || carrier() != Some(false)
        {
            return Err("IFF_NO_CARRIER or TUNSETCARRIER");
        }
        if set_queue(tap, IFF_ATTACH_QUEUE) != EINVAL
            || set_queue(tap, IFF_DETACH_QUEUE) != 0
            || set(tap, TUNSETCARRIER, 1) != EPERM
            || set_queue(tap, IFF_ATTACH_QUEUE) != 0
        {
            return Err("TUNSETQUEUE");
        }

        become_user(1000, 1000);
        let frags = IFF_TAP | IFF_NAPI | IFF_NAPI_FRAGS;
        if try_iff("abivnet0", frags | IFF_MULTI_QUEUE)? != EPERM {
            return Err("IFF_NAPI_FRAGS without CAP_NET_ADMIN");
        }
        become_root();
        if try_iff("abivnet1", IFF_TAP | IFF_NAPI_FRAGS)? != EINVAL
            || try_iff("abivnet1", frags)? != 0
        {
            return Err("IFF_NAPI_FRAGS with and without IFF_NAPI");
        }
        close(tap);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/tun",
    smoke_abi_tun_header_offload_carrier_and_queue
);

/// Each `write` and `writev` is one packet, however long, or none: `EMSGSIZE`
/// for one that is too long, `EIO` for a device that is down. `poll` says when
/// a packet can be written, and `POLLERR` for a file without a device.
fn smoke_abi_tun_writes_are_whole_packets() -> TestResult {
    const EIO: i64 = -5;
    const EMSGSIZE: i64 = -90;
    const POLLIN: u16 = 1;
    const POLLOUT: u16 = 4;
    const POLLERR: u16 = 8;
    /// The Ethernet header, two VLAN tags and the longest packet.
    const LONG: usize = 14 + 8 + 65_535;
    with_setup(|| {
        let _devices = Devices::none();
        let poll = |fd: u64| {
            let mut pollfd = [0u8; 8];
            pollfd[..4].copy_from_slice(&(fd as i32).to_ne_bytes());
            pollfd[4..6].copy_from_slice(&(POLLIN | POLLOUT).to_ne_bytes());
            let now = [0u64; 2];
            let args = a4(pollfd.as_mut_ptr() as u64, 1, now.as_ptr() as u64, 0, 8);
            let _ = sys(Syscall::Ppoll, args);
            u16::from_ne_bytes([pollfd[6], pollfd[7]])
        };
        let mut packet = alloc::vec![0u8; LONG + 1];
        packet[6] = 2;
        packet[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
        let write =
            |fd: u64, len: usize| sys(Syscall::Write, a2(fd, packet.as_ptr() as u64, len as u64));

        let tap = open()?;
        if poll(tap) != POLLERR || write(tap, 60) != EBADFD {
            return Err("a file without a device");
        }
        if set_iff(tap, "abiwrite0", IFF_TAP | IFF_NO_PI) != 0 {
            return Err("root could not make a tap");
        }
        if poll(tap) & POLLOUT != 0 || write(tap, 60) != EIO {
            return Err("a write to a device that is down is not EIO");
        }
        if !narf_net::iface::set_link_state("abiwrite0", true) || poll(tap) & POLLOUT == 0 {
            return Err("a device that is up cannot be written to");
        }
        let count = || {
            narf_net::iface::snapshot_counters()
                .iter()
                .find(|stats| stats.name == "abiwrite0")
                .map_or(0, |stats| stats.rx_packets)
        };
        let before = count();
        if write(tap, LONG) != LONG as i64 || count() != before + 1 {
            return Err("a write of more than 64 KiB is not one packet");
        }
        let half = LONG / 2;
        let iovecs = [
            packet.as_ptr() as u64,
            half as u64,
            packet.as_ptr() as u64,
            (LONG - half) as u64,
        ];
        let written = sys(Syscall::Writev, a2(tap, iovecs.as_ptr() as u64, 2));
        if written != LONG as i64 || count() != before + 2 {
            return Err("a writev of more than 64 KiB is not one packet");
        }
        if write(tap, LONG + 1) != EMSGSIZE || write(tap, 13) != EINVAL || count() != before + 2 {
            return Err("a write that no packet can be");
        }
        close(tap);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/tun", smoke_abi_tun_writes_are_whole_packets);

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
