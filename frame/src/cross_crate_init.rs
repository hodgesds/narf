// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cross-crate fn-pointer hook installation, factored out of
//! `bare_main.rs` so the boot-time wiring is in one readable place
//! instead of scattered through 2.5 KLOC of staged setup.
//!
//! Every entry here is the same shape: a kernel-side crate
//! (filesystem, net, ...) needs a fn pointer from another crate
//! (userspace handlers, drivers, ...) wired in at boot. The
//! receiver crate stores the pointer in an `AtomicUsize` and
//! reads it on demand, so the dep direction stays one-way.

extern crate alloc;

use core::fmt::Write as _;

use narf_console as console;

/// Wire every cross-crate fn-pointer hook the kernel needs at
/// boot time. Called once from `bare_main` after the per-task
/// initialisers (sigaction_init, signal_init,
/// init_per_task_state) have run.
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
pub fn install_all_hooks() {
    // Cgroup membership is keyed by Linux pid and tid, whereas the executor
    // only knows its private TaskId. Install the translation before any cgroup
    // controller activates allocator charging, so memory.max observes the
    // same process identity as cgroup.procs.
    #[cfg(feature = "cgroup")]
    narf_scheduler::install_memory_pid_resolver(narf_userspace::handlers::task_to_pid_raw);
    #[cfg(feature = "cgroup")]
    narf_scheduler::install_process_task_resolver(narf_userspace::handlers::linux_id_to_task_raw);
    #[cfg(feature = "cgroup")]
    narf_scheduler::install_task_tid_resolver(narf_userspace::handlers::task_to_linux_tid_raw);
    // Page cache, tmpfs and copy-on-write pages follow the task's memory
    // policy and `cpuset.mems`.
    narf_userspace::install_mempolicy_hooks();
    install_console_signal_hook();
    install_proc_hooks();
    install_proc_ext_hooks();
    install_proc_path_hooks();
    install_proc_write_hooks();
    install_net_stack();
    install_procfs_net_hooks();
    install_proc_mountinfo_hook();
    #[cfg(feature = "container")]
    install_ns_proc_hooks();
}

/// Mount namespaces back Linux service sandboxing even when the broader
/// container feature is disabled. Their `/proc/self/mountinfo` view must
/// therefore be wired independently of the container-only namespace hooks.
fn install_proc_mountinfo_hook() {
    narf_filesystem::procfs::install_mountinfo_hook(narf_userspace::handlers::proc_ns_mountinfo);
    narf_filesystem::procfs::install_mountinfo_generation_hook(
        narf_userspace::handlers::proc_ns_mountinfo_generation,
    );
    narf_filesystem::install_mount_change_hook(wake_mountinfo_waiters);
    narf_filesystem::propagation::install_task_root_hook(narf_userspace::handlers::task_roots_in);

    // cgroup.events changes on a KERNEL-side transition (a task entering or
    // leaving a cgroup), so no userspace write path exists to hang an
    // inotify event off — yet systemd learns a service's cgroup has settled
    // ONLY via inotify_add_watch(..., "cgroup.events", IN_MODIFY)
    // (systemd src/core/cgroup.c). Without this, every Type=forking start
    // job hangs forever waiting for a notification that never comes.
    narf_filesystem::set_modify_notifier(narf_userspace::notify_modify_inode);
}

/// Wake poll/epoll waiters after a mount-table mutation. `/proc/*/mountinfo`
/// exposes the namespace generation as POLLPRI; the scheduler must be kicked
/// so systemd's libmount monitor drains that edge before it observes SIGCHLD
/// from the successful mount helper.
fn wake_mountinfo_waiters() {
    narf_net::readiness::notify(0);
}

/// Wire the namespace procfs hooks so /proc/<pid>/ns/*, uid_map,
/// gid_map, setgroups, and the per-ns mountinfo view reach the userspace
/// namespace tables. Gated on container (the source of the state)
/// AND linux-compat (where the procfs nodes live).
#[cfg(feature = "container")]
fn install_ns_proc_hooks() {
    narf_filesystem::procfs::install_ns_proc_hooks(
        narf_userspace::handlers::proc_ns_readlink,
        narf_userspace::handlers::proc_ns_mountinfo,
        narf_userspace::handlers::proc_ns_idmap_open,
        narf_userspace::handlers::proc_ns_idmap_owners,
    );
    narf_filesystem::procfs::install_time_ns_hooks(
        narf_userspace::time_ns::proc_offsets_open,
        narf_userspace::time_ns::proc_boottime_offset,
    );
}

#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn install_console_signal_hook() {
    // ^C / ^\ / ^Z input-byte handling into the console driver
    // so they deliver SIGINT/SIGQUIT/SIGTSTP to the foreground
    // process group instead of bubbling up as ASCII bytes.
    narf_filesystem::install_console_signal_hook(
        narf_userspace::handlers::maybe_deliver_signal_for_input,
    );
    // Same job-control signals for pseudoterminals: the shared n_tty
    // discipline raises ^C/^\/^Z to a PTY's foreground process group via
    // this hook (the PTY knows its own fg_pgrp, so it passes it directly).
    narf_filesystem::devfs_pty::install_pty_signal_hook(
        narf_userspace::handlers::deliver_signal_to_pgrp,
    );
    // Ownership of each new /dev/pts/<N>: Linux stamps the ptmx opener's
    // fsuid/fsgid on the slave inode, and the node is mode 0620. Without
    // this the slave stays root-owned and no non-root graphical session can
    // open a terminal.
    narf_filesystem::devfs_pty::install_pty_creds_hook(narf_userspace::handlers::pty_open_fs_ids);
    // devpts `uid=`/`gid=` are ids in the mounter's user namespace.
    narf_filesystem::devfs_pty::install_pty_id_map_hook(
        narf_userspace::handlers::devpts_map_mount_id,
    );
    // Job-control ioctls need the session tables to tell ENOTTY, ESRCH and
    // EPERM apart; the filesystem crate cannot see them.
    narf_filesystem::devfs_pty::install_pty_jobctl_hook(
        narf_userspace::handlers::pty_jobctl_sessions,
    );
    // The privileged tty ioctls test POSIX capabilities, which live in the
    // process tables rather than the filesystem layer.
    narf_filesystem::devfs_pty::install_pty_cap_hook(narf_userspace::handlers::pty_capable);
    // AF_INET datagram sockets keep their port table in the userspace
    // crate, so the UDP RX demux has to ask it before dropping a datagram
    // no in-kernel socket claimed.
    narf_net::udp_sock::install_user_deliver_hook(narf_userspace::socket::deliver_wire_datagram);
    // ... and before it takes a path MTU from a Packet Too Big.
    narf_net::ipv6_stack::install_udp6_socket_hook(narf_userspace::socket::udp6_socket_sends);
    // ICMPv6 errors about their datagrams reach the same sockets.
    narf_net::ipv6_stack::install_udp6_error_hook(narf_userspace::socket::deliver_udp6_icmp_error);
    // `/proc/<pid>/io` reads the per-task accounting, which lives with the
    // other per-task tables in the userspace crate.
    narf_filesystem::procfs::install_io_accounting_hook(
        narf_userspace::handlers::io_accounting_for_pid,
    );
}

fn install_proc_hooks() {
    // /proc per-pid hooks — exposes the live scheduler task list
    // and per-task metadata to /proc/[pid]/* and /proc/self/*.
    narf_filesystem::procfs::install_proc_hooks(
        narf_userspace::handlers::proc_current_pid,
        narf_userspace::handlers::proc_list_pids,
        narf_userspace::handlers::proc_task_info,
    );
    // `/proc/<pid>/mem` and `/proc/<pid>/task/<tid>/mem`: open binds the
    // task's address space after `mm_access` (fs/proc/base.c::proc_mem_open).
    narf_filesystem::procfs::install_proc_mem_hook(narf_userspace::handlers::proc_mem_open);
    // Everything else that the files of a task ask about it, with the access
    // checks of fs/proc/base.c.
    narf_filesystem::procfs::install_proc_task_ops(Some(narf_userspace::proc_task::PROC_TASK_OPS));
    // PID-namespace translation for /proc: resolve reader-namespace path
    // numbers to outer ProcessIds, the caller's outer pid for /proc/self, and
    // the calling thread's tid for /proc/thread-self. Identity in the root
    // namespace.
    narf_filesystem::procfs::install_proc_pidns_hooks(
        narf_userspace::handlers::proc_current_outer_pid,
        narf_userspace::handlers::proc_pid_resolve,
        narf_userspace::handlers::proc_pid_report,
        narf_userspace::handlers::proc_current_tid,
    );
    // /proc/locks — the advisory locks this kernel holds. The file existed
    // and was always empty, under a note deferring it "when POSIX locks
    // land"; they have, and `lslocks` reads exactly this.
    narf_filesystem::procfs::aggregate::register_locks_snapshot_hook(
        narf_userspace::handlers::proc_locks_rows,
    );
    // /proc/<pid>/task/ — the group's threads. Without this the directory
    // lists the leader alone, which is wrong for anything using CLONE_THREAD.
    narf_filesystem::procfs::set_thread_list_hook(narf_userspace::handlers::proc_thread_list);
    narf_filesystem::procfs::install_thread_comm_hooks(
        narf_userspace::handlers::proc_thread_comm,
        narf_userspace::handlers::proc_set_thread_comm,
    );
    narf_filesystem::procfs::set_thread_stat_hook(narf_userspace::handlers::proc_thread_stat);
    narf_filesystem::procfs::set_thread_sched_snapshot_hook(
        narf_userspace::handlers::proc_thread_sched_snapshot,
    );
}

fn install_proc_ext_hooks() {
    // Extended /proc/[pid]/* read hooks: fd, rlimits, environ, auxv.
    narf_filesystem::procfs::install_proc_ext_hooks(
        narf_userspace::handlers::fd_path_of,
        narf_userspace::handlers::rlimits_of,
        narf_userspace::handlers::proc_environ_of,
        narf_userspace::handlers::proc_auxv_of,
    );
    // /proc/<pid>/fd enumeration: the exact open fd set from the fd table.
    narf_filesystem::procfs::set_fd_list_hook(narf_userspace::handlers::proc_fd_list);
    // /proc/<pid>/personality: the per-task execution domain + flags.
    narf_filesystem::procfs::set_personality_hook(narf_userspace::handlers::personality_of_pid);
    // /proc/<pid>/timerslack_ns: the task's `timer_slack_ns`.
    narf_filesystem::procfs::set_timerslack_hooks(
        narf_userspace::timer_slack::proc_timerslack_get,
        narf_userspace::timer_slack::proc_timerslack_set,
    );
    // /proc/timer_list names a user task's timers by its comm.
    narf_filesystem::procfs::timer_list::set_task_comm_hook(
        narf_userspace::handlers::proc_comm_of_task,
    );
    // /proc/<pid>/{sched,schedstat,wchan,syscall}: the per-task scheduler
    // accounting and the saved frame of a task parked in a syscall.
    narf_filesystem::procfs::set_sched_snapshot_hook(narf_userspace::handlers::proc_sched_snapshot);
    // /proc/sysvipc/{sem,msg,shm}: the SysV IPC tables ipcs/lsipc read.
    narf_filesystem::procfs::set_sysvipc_hook(narf_userspace::proc_sysvipc_table);
    // /sys/class/net/<dev>: every interface the network stack has, in its network
    // namespace and under the name and ifindex rtnetlink reports, so udev's database (keyed on
    // ifindex) and NetworkManager agree about which device is which.
    narf_filesystem::install_net_snapshot_hook(|| {
        let wireless = narf_wireless::registry::list();
        let devices = narf_net::iface::snapshot_for_sysfs().into_iter();
        devices.map(|nic| net_iface_info(nic, &wireless)).collect()
    });
    narf_filesystem::sysfs::install_net_device_hook(|key| {
        let nic = narf_net::iface::snapshot_by_sysfs_key(key)?;
        Some(net_iface_info(nic, &narf_wireless::registry::list()))
    });
    narf_filesystem::sysfs::install_net_iflink_hook(|key| {
        let nic = narf_net::iface::snapshot_by_sysfs_key(key)?;
        Some(narf_net::netlink_route::link_ops::dev_get_iflink(&nic))
    });
    // /sys/bus/pci/devices/<PF>/sriov_numvfs: resolve the function
    // to its netdev (the driver_info bus_info match the snapshot
    // hook above uses for pci_parent), in whatever network namespace it
    // is, and drive the PF's NicControl SR-IOV admin path.
    narf_filesystem::install_sriov_hook(|segment, bus, device, function, set| {
        let address = narf_bus::PcieAddr {
            segment,
            bus,
            device,
            function,
        };
        let expected = alloc::format!("{address:?}");
        let name = narf_net::iface::snapshot_every_namespace()
            .into_iter()
            .find_map(|nic| {
                let (_, _, bus_info) = narf_net::iface::driver_info(&nic.name)?;
                let bus_str = bus_info.strip_prefix("pcie:").unwrap_or(&bus_info);
                (bus_str == expected).then_some(nic.name)
            })?;
        Some(match set {
            None => narf_net::nic::sriov_num_vfs(&name),
            Some(num_vfs) => narf_net::nic::set_sriov_num_vfs(&name, num_vfs).map(|()| num_vfs),
        })
    });
    // /proc/<pid>/fdinfo/<n> "Pid:"/"NSpid:" lines for pidfd fds —
    // systemd's pidfd_get_pid() fallback parses these after pidfd_spawn.
    narf_filesystem::procfs::set_fd_pidfd_pid_hook(narf_userspace::handlers::proc_fd_pidfd_pid);
}

fn install_proc_path_hooks() {
    // /proc/[pid]/{exe,cwd,root} magic-link targets: exec'd image path
    // (published by sys_execve), per-task cwd, and the chroot prefix.
    narf_filesystem::procfs::install_proc_path_hooks(
        narf_userspace::handlers::proc_exe_path,
        narf_userspace::handlers::proc_cwd_path,
        narf_userspace::handlers::proc_root_path,
    );
}

fn install_proc_write_hooks() {
    // Writable per-pid procfs hooks: comm, oom_score_adj, coredump_filter.
    narf_filesystem::procfs::install_proc_write_hooks(
        narf_userspace::handlers::proc_set_comm,
        narf_userspace::handlers::proc_oom_adj_of,
        narf_userspace::handlers::proc_set_oom_adj,
        narf_userspace::handlers::proc_coredump_filter_of,
        narf_userspace::handlers::proc_set_coredump_filter,
        narf_userspace::handlers::proc_oom_score_of,
    );
}

#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn install_net_stack() {
    // TCP-over-NIC: register the RX dispatch handler and spawn an
    // async kernel task that drains the NIC RX ring. Inline drain
    // via `iface::drain_pump` covers the syscall-context busy
    // wait; this background task picks up frames between syscalls.
    narf_net::netfilter::conntrack::set_max_from_ram(
        narf_memory::frame::stats().total as u64 * narf_memory::PAGE_SIZE,
    );
    narf_net::tcp_stack::init();

    start_net_events();

    // The IPv4 ID generator (`__ip_select_ident`) and the `inet_id` seed
    // draw from the kernel CSPRNG, which lives in narf-filesystem.
    narf_net::ip_output::install_random_hook(
        narf_filesystem::csprng::fill,
        narf_filesystem::csprng::is_seeded,
        narf_filesystem::csprng::add_uncredited,
    );
    // `register_random_vmfork_notifier(&vm_notifier)` in `wg_device_init`.
    narf_filesystem::csprng::register_vmfork_notifier(
        narf_net::wireguard::device::expire_all_sessions,
    );

    // Loopback. `register_loopback` had NO caller outside the tests, so a
    // real boot had no "lo" interface at all — and nothing assigned
    // 127.0.0.1/8, so `install_connected_route` never ran either and the FIB
    // carried no 127.0.0.0/8 entry. route.rs's own module doc has always said
    // "127.0.0.0/8 is a special connected route installed at boot on the 'lo'
    // interface"; this is what finally makes that true.
    //
    // It was invisible from userspace because netlink SYNTHESISES lo for
    // link, address and route dumps, so `ip addr` and `ip route` showed a
    // loopback that the kernel's own FIB did not have. And AF_INET loopback
    // connects never noticed: `SocketState::InetListener` serves 127.0.0.1
    // in-process through INET_LISTENERS, bypassing routing entirely.
    //
    // What did notice is everything that routes for real. `iface::for_dst`
    // falls back to `primary_in()` when the lookup misses, and that is the
    // snapshot "TCP / UDP / ICMP send paths use to stamp the source MAC and
    // dispatch the frame" — so a datagram addressed to 127.0.0.1 was handed
    // to the physical NIC and put on the wire.
    {
        let authority = narf_net::bootstrap_authority();
        match narf_net::register_loopback(&authority) {
            Ok(_handle) => {
                // The dispatch registry `for_dst`/`lookup_in` read is a
                // DIFFERENT store from the cap-gated device registry above —
                // NIC drivers call into it directly. Without an entry there a
                // 127.0.0.0/8 route resolves to an iface dispatch cannot
                // find, and `for_dst` falls back to the physical NIC.
                narf_net::iface::register_loopback_iface();
                // Auto-installs the 127.0.0.0/8 connected route via
                // `ifaddr::iface_add_addr` -> `route::install_connected_route`.
                narf_net::iface::add_addr("lo", [127, 0, 0, 1], 8);
                let _ = writeln!(console::Writer, "  net: lo registered, 127.0.0.1/8");
            }
            Err(e) => {
                let _ = writeln!(console::Writer, "  net: loopback register failed: {e:?}");
            }
        }
    }

    let _ = writeln!(
        console::Writer,
        "  net: tcp_stack init; iface count = {}",
        narf_net::iface::count()
    );

    // Driver probing happened during the initcall stages, but the snapshot
    // hook and the real loopback interface are installed here. Build sysfs
    // only now, when the complete interface inventory exists, and place its
    // ADD events in the bounded replay window before PID 1 starts udevd.
    // Doing this from Stage::Late ran too early and queued zero devices.
    narf_filesystem::sysfs::install_mounter_net_ns(caller_net_ns_id);
    narf_filesystem::sysfs::populate_net_class();
    narf_filesystem::uevent::begin_boot_udevd_replay();
    let events = narf_filesystem::sysfs::emit_net_device_add_events();
    let _ = writeln!(
        console::Writer,
        "  net: queued {} canonical sysfs ADD event(s)",
        events,
    );
    // Keep `/sys/class/net/<dev>` and uevents synchronized for interfaces
    // registered after boot (e.g. async-firmware Wi-Fi radios and P2P links).
    narf_net::iface::install_net_sysfs_hook(|event| match event {
        narf_net::iface::NetSysfsEvent::Added(name)
        | narf_net::iface::NetSysfsEvent::Updated(name) => {
            narf_filesystem::sysfs::sync_net_iface(name, true);
        }
        narf_net::iface::NetSysfsEvent::Removed(name) => {
            narf_filesystem::sysfs::unpublish_net_iface(name);
        }
    });
    // QEMU SLIRP static config: the user-mode network backend always
    // hands the guest 10.0.2.15/24 with the gateway + DNS at 10.0.2.2.
    // Assign it statically to the virtio-net iface so a guest server is
    // reachable from the host through `-netdev user,hostfwd=...` (the
    // off-box serving smoke). This is Linux's kernel-level IP
    // autoconfiguration (`ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off`,
    // net/ipv4/ipconfig.c): `ic_open_devs` brings the device up, then the
    // address and default route are set. Without it a NIC is born down and
    // unconfigured and userspace (NetworkManager) configures it — a
    // configured interface would be adopted as "externally" managed and
    // never DHCP'd. Opt-in feature: distro boots leave it off.
    #[cfg(feature = "qemu-net")]
    {
        let vnet = narf_drivers_virtio::net_pci::primary_iface_name();
        narf_net::iface::set_link_state(vnet, true);
        narf_net::iface::add_addr(vnet, [10, 0, 2, 15], 24);
        narf_net::iface::set_iface_ipv4(vnet, [10, 0, 2, 15], [10, 0, 2, 2]);
        let _ = writeln!(
            console::Writer,
            "  net: qemu-net static config — {} = 10.0.2.15/24 gw 10.0.2.2 ({} virtio-net queue pair(s))",
            vnet,
            narf_drivers_virtio::net_pci::primary_num_pairs()
        );
    }
    // e1000 receive needs no boot-time poller: each probed port runs its own
    // interrupt-driven pump (`e1000_rx_pump`, NAPI's shape) and installs
    // `rx_pump_step` as the stack's busy-wait drain, as igb and vmxnet3 do.
    // A global 1 ms poller here woke the boot CPU 1000 times a second for
    // the life of the system, e1000 present or not (Linux: no device, no
    // timer).
}

// ── /proc/net/* — bridge the net stack into procfs ──────────────
//
// The per-subsystem snapshot APIs live in `narf-net`; the per-file
// renderers live in `narf-filesystem::procfs::net`. This module
// stitches them together by installing fn-pointer hooks the
// renderers call on every `read()`.
//
// Per-subsystem snapshot types differ between the source (typed
// per crate) and the FS surface (a single SnapshotXxx wire-format
// type per file). Tiny adapter fns convert one to the other.

/// What sysfs shows of the device `nic`.
fn net_iface_info(
    nic: narf_net::iface::NetIfaceSnapshot,
    wireless: &[alloc::sync::Arc<dyn narf_wireless::WirelessNetIface>],
) -> narf_filesystem::sysfs::NetIfaceInfo {
    let pci_parent =
        narf_net::iface::driver_info(&nic.name).and_then(|(driver, _version, bus_info)| {
            narf_bus::devices().into_iter().find_map(|device| {
                let narf_bus::BusAddr::Pcie(address) = device.addr else {
                    return None;
                };
                let expected = alloc::format!("{address:?}");
                let bus_str = bus_info.strip_prefix("pcie:").unwrap_or(&bus_info);
                if bus_str != expected {
                    return None;
                }
                Some(narf_filesystem::sysfs::NetPciParent {
                    segment: address.segment,
                    bus: address.bus,
                    device: address.device,
                    function: address.function,
                    vendor_id: device.id.vendor,
                    device_id: device.id.device,
                    subsystem_vendor_id: device.id.subsystem_vendor,
                    subsystem_device_id: device.id.subsystem_id,
                    class: device.id.class,
                    driver: alloc::string::String::from(driver),
                })
            })
        });
    // Every radio is one of the initial namespace.
    let is_wireless = nic.net_ns_id == 0
        && (nic.name.starts_with("wlan")
            || nic.name.starts_with("p2p-")
            || nic.link_layer == narf_net::iface::LinkLayer::Ieee80211Radiotap
            || wireless.iter().any(|iface| iface.name() == nic.name));
    narf_filesystem::sysfs::NetIfaceInfo {
        loopback: nic.name == "lo",
        key: narf_net::iface::sysfs_key(nic.net_ns_id, &nic.name).into_owned(),
        net_ns: nic.net_ns_id,
        name: alloc::string::String::from(&*nic.ifname),
        is_wireless,
        mac: nic.mac,
        mtu: nic.mtu,
        link_up: nic.link_up,
        carrier: nic.carrier,
        ifindex: nic.ifindex,
        promisc: nic.promisc,
        allmulti: nic.allmulti,
        name_assign_type: nic.name_assign_type,
        addr_assign_type: nic.addr_assign_type,
        dev_id: nic.dev_id,
        dev_port: nic.dev_port,
        link_mode: nic.link_mode,
        netdev_group: nic.netdev_group,
        dormant: nic.dormant,
        testing: nic.testing,
        carrier_changes: nic.carrier_changes,
        carrier_up_count: nic.carrier_up_count,
        carrier_down_count: nic.carrier_down_count,
        speed_mbps: nic.speed_mbps,
        duplex: nic.duplex.map(|duplex| match duplex {
            narf_net::iface::LinkDuplex::Half => narf_filesystem::sysfs::NetDuplex::Half,
            narf_net::iface::LinkDuplex::Full => narf_filesystem::sysfs::NetDuplex::Full,
        }),
        ifalias: nic.ifalias,
        tx_queue_len: nic.tx_queue_len,
        gro_flush_timeout_ns: nic.gro_flush_timeout_ns,
        napi_defer_hard_irqs: nic.napi_defer_hard_irqs,
        proto_down: nic.proto_down,
        threaded: nic.threaded,
        stats: narf_filesystem::sysfs::NetIfaceStats {
            rx_packets: nic.stats.rx_packets,
            tx_packets: nic.stats.tx_packets,
            rx_bytes: nic.stats.rx_bytes,
            tx_bytes: nic.stats.tx_bytes,
            rx_errors: nic.stats.rx_errs,
            tx_errors: nic.stats.tx_errs,
            rx_dropped: nic.stats.rx_drop,
            tx_dropped: nic.stats.tx_drop,
            multicast: nic.stats.rx_multicast,
            collisions: nic.stats.tx_colls,
            rx_length_errors: nic.stats.rx_length_errors,
            rx_over_errors: nic.stats.rx_over_errors,
            rx_crc_errors: nic.stats.rx_crc_errors,
            rx_frame_errors: nic.stats.rx_frame,
            rx_fifo_errors: nic.stats.rx_fifo,
            rx_missed_errors: nic.stats.rx_missed_errors,
            tx_aborted_errors: nic.stats.tx_aborted_errors,
            tx_carrier_errors: nic.stats.tx_carrier,
            tx_fifo_errors: nic.stats.tx_fifo,
            tx_heartbeat_errors: nic.stats.tx_heartbeat_errors,
            tx_window_errors: nic.stats.tx_window_errors,
            rx_compressed: nic.stats.rx_compressed,
            tx_compressed: nic.stats.tx_compressed,
            rx_nohandler: nic.stats.rx_nohandler,
        },
        pci_parent,
    }
}

/// The network namespace of the task reading or writing a file
/// (`current->nsproxy->net_ns`).
fn caller_net_ns_id() -> u64 {
    #[cfg(feature = "container")]
    if let Some(ns) =
        narf_userspace::namespaces::current_net_ns(narf_userspace::handlers::current_task_id())
    {
        return ns.id();
    }
    0
}

/// The errno a bonding sysfs store returns, as the write reports it.
fn bond_store_errno(errno: i32) -> narf_filesystem::FsError {
    use narf_filesystem::FsError;
    match errno {
        1 => FsError::OperationNotPermitted,
        2 => FsError::NotFound,
        12 => FsError::OutOfMemory,
        13 => FsError::PermissionDenied,
        // No variant for -ENOTEMPTY (39), a bond with slaves.
        16 | 39 => FsError::Busy,
        17 => FsError::AlreadyExists,
        19 => FsError::NoDevice,
        31 => FsError::TooManyLinks,
        95 => FsError::OperationNotSupported,
        _ => FsError::InvalidData,
    }
}

/// `capable(CAP_NET_ADMIN)` of the task reading a file.
fn caller_net_admin() -> bool {
    const CAP_NET_ADMIN: u32 = 12;
    narf_filesystem::caller_capable(CAP_NET_ADMIN)
}

fn install_procfs_net_hooks() {
    use narf_filesystem::procfs::net as pn;

    // /proc/net/bonding/<dev> (#4074): net owns the bond state,
    // filesystem owns the proc registry.
    fn bond_proc_add(name: &str, net_ns_id: u64) {
        let path = alloc::format!("net/bonding/{name}");
        narf_filesystem::procfs::net::register_named_table(&path, name, net_ns_id, |name| {
            narf_net::bonding::proc_dev_show(name, caller_net_admin())
        });
    }
    fn bond_proc_remove(name: &str) {
        let path = alloc::format!("net/bonding/{name}");
        narf_filesystem::procfs::net::unregister_named_table(&path);
    }
    narf_net::bonding::install_proc_hooks(bond_proc_add, bond_proc_remove);
    // /sys/class/net/bonding_masters (#4074): same ownership split. Linux
    // has one per network namespace (`bond_create_sysfs`).
    narf_filesystem::sysfs::install_bonding_masters(
        narf_net::bonding::masters_show,
        |net_ns_id, buf| narf_net::bonding::masters_store(net_ns_id, buf).map_err(bond_store_errno),
    );
    narf_filesystem::sysfs::install_bonding_attrs(narf_filesystem::sysfs::BondingAttrHooks {
        is_bond: narf_net::bonding::is_bond_netdev,
        attrs: narf_net::bonding::BOND_SYSFS_ATTRS,
        show: |bond, attr| narf_net::bonding::bonding_sysfs_show(bond, attr, caller_net_admin()),
        store: |bond, attr, buf| {
            narf_net::bonding::bonding_sysfs_store(bond, attr, buf).map_err(bond_store_errno)
        },
        flags: |name| {
            let noarp = if narf_net::ipvlan::is_noarp(name) {
                narf_net::netlink_route::IFF_NOARP
            } else {
                0
            };
            let uid = narf_net::iface::uid_of(name);
            noarp | uid.map_or(0, |uid| narf_net::bonding::dev_flags(name, uid))
        },
        slave_attrs: narf_net::bonding::BOND_SLAVE_SYSFS_ATTRS,
        slave_show: narf_net::bonding::bonding_slave_sysfs_show,
    });
    narf_net::bonding::install_slave_sysfs_hook(narf_filesystem::sysfs::sync_bonding_slave);
    let _ = narf_filesystem::sysfs::install_net_links_hook(Some(narf_net::netdev_adj::sysfs_links));
    narf_net::netdev_adj::install_sysfs_links_hook(narf_filesystem::sysfs::sync_net_links);
    // /sys/class/net/<port>/brport (br_sysfs_if.c) and
    // /sys/class/net/<bridge>/bridge (br_sysfs_br.c).
    let _ = narf_filesystem::sysfs::install_bridge_port_attrs(Some(
        narf_filesystem::sysfs::BridgePortHooks {
            is_bridge: narf_net::bridge::is_bridge_master,
            bridge_of: narf_net::bridge::bridge_of_port,
            attrs: narf_net::bridge::BRPORT_SYSFS_ATTRS,
            show: narf_net::bridge::brport_sysfs_show,
            store: |port, attr, buf| {
                if !caller_net_admin() {
                    return Err(narf_filesystem::FsError::OperationNotPermitted);
                }
                narf_net::bridge::brport_sysfs_store(port, attr, buf).map_err(|errno| match errno {
                    34 => narf_filesystem::FsError::OutOfRange,
                    errno => bond_store_errno(errno),
                })
            },
            bridge_attrs: narf_net::bridge::BRIDGE_SYSFS_ATTRS,
            bridge_show: narf_net::bridge::bridge_sysfs_show,
            bridge_store: |name, attr, buf| {
                if !caller_net_admin() {
                    return Err(narf_filesystem::FsError::OperationNotPermitted);
                }
                narf_net::bridge::bridge_sysfs_store(name, attr, buf).map_err(|errno| match errno {
                    34 => narf_filesystem::FsError::OutOfRange,
                    errno => bond_store_errno(errno),
                })
            },
            bridge_forward: |name, offset, buf| {
                narf_net::bridge::bridge_sysfs_forward(name, offset, buf).map_err(bond_store_errno)
            },
        },
    ));
    narf_net::bridge::install_port_sysfs_hook(narf_filesystem::sysfs::sync_bridge_port);
    // /dev/net/tun (#4092): chardev hooks into the tun device core.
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
        read: narf_net::tun_pi::tun_read,
        write: narf_net::tun_pi::tun_write,
        set_persist: narf_net::tun_pi::tun_set_persist,
        set_owner_group: narf_net::tun_pi::tun_set_owner_group,
        readable: narf_net::tun_pi::tun_readable,
    });
    // /dev/vhost-* (#4107): chardev hooks into the vhost core.
    narf_filesystem::devfs_misc::install_vhost_hooks(narf_filesystem::devfs_misc::VhostHooks {
        open: narf_drivers_virtio::vhost_model::vhost_open,
        close: narf_drivers_virtio::vhost_model::vhost_close,
        owned: narf_drivers_virtio::vhost_model::vhost_owned,
        ioctl: narf_drivers_virtio::vhost_model::vhost_ioctl_bytes,
    });
    // Builtin virtio leaf drivers claim bound mmio devices.
    narf_drivers_virtio::register_builtin_leaf_drivers();

    pn::install_conntrack_count(narf_net::netfilter::conntrack::count_in);
    pn::install_sock_mem(sock_mem_adapter);
    let frames = narf_memory::frame_stats();
    narf_lib::sysctl::ipv4::init_memory_limits(frames.free as u64, frames.total as u64);
    pn::install_hooks(
        tcp_adapter,
        udp_adapter,
        narf_userspace::socket::raw4_snapshot_in,
        arp_adapter,
        route_adapter,
        iface_counters_adapter,
        ipv6_ifaddr_adapter,
        ipv6_route_adapter,
        conntrack_adapter,
        snmp_adapter,
        tcp6_adapter,
        udp6_adapter,
        narf_userspace::socket::raw6_snapshot_in,
    );
    // Register the actual /proc/net/* files on the procfs registry.
    pn::register_all();
    install_net_settings();
}

/// IPv4 and IPv6 hear of devices, and of writes to their settings, from here on. The
/// kernel tests run without [`install_all_hooks`] and call this themselves.
pub(crate) fn start_net_events() {
    // The kernel's own tests count the frames and routes of their devices.
    #[cfg(feature = "kernel-test")]
    {
        narf_lib::sysctl::ipv6::configure_for_tests();
        narf_net::ipv6::mcast::configure_for_tests();
    }
    narf_net::netlink_route::netconf4::init();
    narf_net::igmp::init();
    narf_net::ipv6::conf::init();
}

/// `/proc/sys/net` with the settings of every device, the IPv6 counters and the multicast
/// groups. The kernel tests run without [`install_all_hooks`] and need these.
pub(crate) fn install_net_settings() {
    use narf_filesystem::procfs::net as pn;
    pn::install_snmp6(narf_net::ipv6::mib::render);
    pn::install_ipv4_groups(pn::Ipv4Groups {
        igmp: narf_net::igmp::render_igmp,
        mcfilter: narf_net::igmp::render_mcfilter,
    });
    pn::install_ipv6_groups(pn::Ipv6Groups {
        igmp6: narf_net::ipv6::mcast::render_igmp6,
        mcfilter6: narf_net::ipv6::mcast::render_mcfilter6,
        anycast6: narf_net::ipv6::anycast::render,
    });
    // Register the system-wide /proc/sys/net/* sysctl keys.
    narf_filesystem::procfs::sys_net::register_all();
    narf_filesystem::procfs::sys_net::install_device_names(
        narf_filesystem::procfs::sys_net::DeviceNames {
            net: narf_net::iface::net_ns_of,
            key: |net_ns_id, name| {
                narf_net::iface::dev_get_by_name(net_ns_id, name).map(|dev| dev.name)
            },
            shown: |net_ns_id, key| {
                narf_net::iface::net_ns_of(key).map(|_| device_name(net_ns_id, key))
            },
        },
    );

    // The reverse direction: let `narf-net` publish each interface's
    // `/proc/sys/net/ipv4/conf/<dev>/*` keys as it registers the interface.
    // procfs cannot enumerate interfaces itself, and the per-device keys
    // cannot be static `SysctlEntry`s, so the net stack drives this.
    narf_net::iface::install_dev_conf_hook(narf_filesystem::procfs::sys_net::dev_conf_event);
    // Interfaces registered before this point (the boot-time NICs) predate
    // the hook, so publish their keys now.
    for e in narf_net::iface::snapshot_all() {
        narf_filesystem::procfs::sys_net::register_dev_conf(&e.name);
    }
}

/// The row of one connection, with the user and the inode of its socket. One that `accept`
/// has not returned has no inode, and the user of its listener.
fn tcp_row<A>(
    t: narf_net::tcp::core::TcbSnapshot<A>,
) -> narf_filesystem::procfs::net::TcbSnapshot<A> {
    use narf_filesystem::procfs::net::TcpRow;
    use narf_net::tcp::core::RowKind;
    use narf_userspace::handlers::tcb_socket;
    let (uid, inode) = match (t.kind, t.listener) {
        (RowKind::TimeWait, _) => (0, 0),
        (_, Some(listener)) => (tcb_socket(listener).map_or(0, |(uid, _)| uid), 0),
        (_, None) => tcb_socket(t.id).unwrap_or((0, 0)),
    };
    narf_filesystem::procfs::net::TcbSnapshot {
        row: match t.kind {
            RowKind::Socket => TcpRow::Socket,
            RowKind::Request => TcpRow::Request,
            RowKind::TimeWait => TcpRow::TimeWait,
        },
        timer_expires: t.timer_expires(),
        local_addr: t.local_addr,
        local_port: t.local_port,
        remote_addr: t.remote_addr,
        remote_port: t.remote_port,
        state_code: t.state_code,
        tx_queue: t.tx_queue,
        rx_queue: t.rx_queue,
        retrnsmt: t.retrnsmt,
        timer_active: t.timer_active,
        probes_out: t.probes_out,
        rto: t.rto,
        ack_timeout: t.ack_timeout,
        ack_mode: t.ack_mode,
        snd_cwnd: t.snd_cwnd,
        snd_ssthresh: t.snd_ssthresh,
        uid,
        timeout: 0,
        inode,
    }
}

fn tcp_adapter(net_ns_id: u64) -> alloc::vec::Vec<narf_filesystem::procfs::net::TcbSnapshot> {
    narf_net::tcp::core::snapshot_in(net_ns_id)
        .into_iter()
        .map(tcp_row)
        .chain(narf_userspace::socket::tcp4_loopback_snapshot_in(net_ns_id))
        .collect()
}

fn udp_adapter(net_ns_id: u64) -> alloc::vec::Vec<narf_filesystem::procfs::net::UdpSocketSnapshot> {
    narf_net::udp_sock::snapshot_in(net_ns_id)
        .into_iter()
        .map(|u| narf_filesystem::procfs::net::UdpSocketSnapshot {
            local_addr: u.local_addr,
            local_port: u.local_port,
            remote_addr: u.remote_addr,
            remote_port: u.remote_port,
            state_code: u.state_code,
            tx_queue: u.tx_queue,
            rx_queue: u.rx_queue,
            uid: 0,
            inode: 0,
            drops: 0,
        })
        .chain(
            narf_userspace::socket::udp_snapshot_in(net_ns_id)
                .into_iter()
                .map(|u| narf_filesystem::procfs::net::UdpSocketSnapshot {
                    local_addr: u.local_addr,
                    local_port: u.local_port,
                    remote_addr: u.remote_addr,
                    remote_port: u.remote_port,
                    state_code: u.state_code,
                    tx_queue: u.tx_queue,
                    rx_queue: u.rx_queue,
                    uid: u.uid,
                    inode: u.inode,
                    drops: u.drops,
                }),
        )
        .collect()
}

/// The name that programs see of the device that the net stack calls `key`.
fn device_name(net_ns_id: u64, key: &str) -> alloc::string::String {
    alloc::string::String::from(&*narf_net::iface::ifname_in(net_ns_id, key))
}

fn arp_adapter(net_ns_id: u64) -> alloc::vec::Vec<narf_filesystem::procfs::net::ArpSnapshot> {
    narf_net::arp_cache::snapshot_in(net_ns_id)
        .into_iter()
        .map(|a| narf_filesystem::procfs::net::ArpSnapshot {
            ip: a.ip,
            mac: a.mac,
            iface: device_name(net_ns_id, &a.iface),
            flags: a.flags,
        })
        .collect()
}

fn route_adapter(net_ns_id: u64) -> alloc::vec::Vec<narf_filesystem::procfs::net::RouteSnapshot> {
    narf_net::route::snapshot_in(net_ns_id)
        .into_iter()
        .map(|r| narf_filesystem::procfs::net::RouteSnapshot {
            iface: device_name(net_ns_id, &r.iface),
            dst: r.dst,
            gateway: r.gateway,
            flags: r.flags,
            refcnt: r.refcnt,
            use_count: r.use_count,
            metric: r.metric,
            mask: r.mask,
            mtu: r.mtu,
            window: r.window,
            irtt: r.irtt,
        })
        .collect()
}

fn iface_counters_adapter(
    net_ns_id: u64,
) -> alloc::vec::Vec<narf_filesystem::procfs::net::IfaceCounterSnapshot> {
    narf_net::iface::proc_dev_counters_in(net_ns_id)
        .into_iter()
        .map(|c| narf_filesystem::procfs::net::IfaceCounterSnapshot {
            name: c.name,
            rx_bytes: c.rx_bytes,
            rx_packets: c.rx_packets,
            rx_errs: c.rx_errs,
            rx_drop: c.rx_drop,
            rx_fifo: c.rx_fifo,
            rx_frame: c.rx_frame,
            rx_compressed: c.rx_compressed,
            rx_multicast: c.rx_multicast,
            tx_bytes: c.tx_bytes,
            tx_packets: c.tx_packets,
            tx_errs: c.tx_errs,
            tx_drop: c.tx_drop,
            tx_fifo: c.tx_fifo,
            tx_colls: c.tx_colls,
            tx_carrier: c.tx_carrier,
            tx_compressed: c.tx_compressed,
        })
        .collect()
}

fn ipv6_ifaddr_adapter(
    net_ns_id: u64,
) -> alloc::vec::Vec<narf_filesystem::procfs::net::Ipv6IfAddrSnapshot> {
    narf_net::ipv6::addrs::snapshot_in(net_ns_id)
        .into_iter()
        .map(|a| narf_filesystem::procfs::net::Ipv6IfAddrSnapshot {
            iface: device_name(net_ns_id, &a.iface),
            addr: a.addr,
            ifindex: a.ifindex,
            prefix_len: a.prefix_len,
            scope: a.scope,
            flags: a.flags,
        })
        .collect()
}

fn ipv6_route_adapter(
    net_ns_id: u64,
) -> alloc::vec::Vec<narf_filesystem::procfs::net::Ipv6RouteSnapshot> {
    narf_net::ipv6::route::snapshot_in(net_ns_id)
        .into_iter()
        .map(|r| narf_filesystem::procfs::net::Ipv6RouteSnapshot {
            dst: r.dst,
            dst_prefix_len: r.dst_prefix_len,
            src: r.src,
            src_prefix_len: r.src_prefix_len,
            gateway: r.gateway,
            metric: r.metric,
            refcnt: r.refcnt,
            use_count: r.use_count,
            flags: r.flags,
            iface: device_name(net_ns_id, &r.iface),
        })
        .collect()
}

fn conntrack_adapter(
    net_ns_id: u64,
) -> alloc::vec::Vec<narf_filesystem::procfs::net::ConntrackSnapshot> {
    use narf_net::netfilter::conntrack;

    fn row<A: Into<core::net::IpAddr>>(
        c: conntrack::ConntrackSnapshot<A>,
    ) -> narf_filesystem::procfs::net::ConntrackSnapshot {
        narf_filesystem::procfs::net::ConntrackSnapshot {
            l3proto: c.l3proto,
            l3proto_num: c.l3proto_num,
            l4proto: c.l4proto,
            l4proto_num: c.l4proto_num,
            timeout: c.timeout,
            state: c.state,
            orig_src: c.orig_src.into(),
            orig_dst: c.orig_dst.into(),
            orig_sport: c.orig_sport,
            orig_dport: c.orig_dport,
            reply_src: c.reply_src.into(),
            reply_dst: c.reply_dst.into(),
            reply_sport: c.reply_sport,
            reply_dport: c.reply_dport,
            seen_reply: c.seen_reply,
            assured: c.assured,
            use_count: c.use_count,
        }
    }
    let flows = conntrack::snapshot_in(net_ns_id).into_iter().map(row);
    let flows6 = conntrack::snapshot6_in(net_ns_id).into_iter().map(row);
    flows.chain(flows6).collect()
}

fn sock_mem_adapter(net_ns_id: u64) -> narf_filesystem::procfs::net::SockMem {
    use narf_net::sk_mem::{TCP_MEM, UDP_MEM};
    narf_filesystem::procfs::net::SockMem {
        tcp: TCP_MEM.allocated(),
        udp: UDP_MEM.allocated(),
        tcp_sockets: TCP_MEM.sockets(),
        tcp_orphans: narf_net::tcp::mem::orphans(),
        frag4: narf_net::ip_fragment::usage_in(net_ns_id),
        frag6: narf_net::ipv6_stack::reassembly_usage_in(net_ns_id),
    }
}

fn snmp_adapter(net_ns_id: u64) -> narf_filesystem::procfs::net::SnmpMib {
    use narf_lib::sysctl::ipv4_conf::{all, Key};
    use narf_lib::sysctl::tcp_mib::TcpMib;
    use narf_net::ip_mib::{self, Ip};
    let ip = |what: Ip| ip_mib::get(net_ns_id, what);
    let ctl = narf_lib::sysctl::tcp::of(net_ns_id);
    let tcp = |counter: TcpMib| ctl.mib.get(counter);
    // `TCP_MIB_CURRESTAB`, with the ends of connections within the host.
    let established = narf_net::tcp::core::established_in(net_ns_id)
        + narf_userspace::socket::tcp_established_within_host(net_ns_id);
    let reasm = narf_net::ip_fragment::stats_in(net_ns_id);
    let frag = narf_net::ip_output::frag_stats_in(net_ns_id);
    let mem = narf_net::sk_mem::mib_in(net_ns_id);
    let udp = narf_net::udp_rx::mib_in(net_ns_id);
    let (icmp_global, icmp_host) = narf_net::icmp_limit::refused_in(net_ns_id);
    let icmp = narf_net::icmp_mib::snapshot_in(net_ns_id);
    let mut tcp_ext = narf_net::tcp::mib::snapshot(net_ns_id);
    tcp_ext.extend(mem.tcp_ext());
    narf_filesystem::procfs::net::SnmpMib {
        udp_in_datagrams: udp.in_datagrams,
        udp_no_ports: udp.no_ports,
        udp_in_errors: mem.udp4.rcvbuf + mem.udp4.mem + udp.in_errors,
        udp_out_datagrams: udp.out_datagrams,
        udp_sndbuf_errors: udp.sndbuf_errors,
        udp_in_csum_errors: udp.in_csum_errors,
        udp_ignored_multi: udp.ignored_multi,
        udp_rcvbuf_errors: mem.udp4.rcvbuf,
        udp_mem_errors: mem.udp4.mem,
        icmp_in_msgs: icmp.in_msgs,
        icmp_in_errors: icmp.in_errors,
        icmp_in_csum_errors: icmp.in_csum_errors,
        icmp_out_msgs: icmp.out_msgs,
        icmp_out_errors: icmp.out_errors,
        icmp_types: icmp.types,
        icmp_out_rate_limit_global: icmp_global,
        icmp_out_rate_limit_host: icmp_host,
        ip_in_receives: ip(Ip::InReceives),
        ip_in_hdr_errors: ip(Ip::InHdrErrors),
        ip_in_addr_errors: ip(Ip::InAddrErrors),
        ip_forwd_datagrams: ip(Ip::ForwDatagrams),
        ip_in_discards: ip(Ip::InDiscards),
        ip_in_delivers: ip(Ip::InDelivers),
        ip_out_requests: ip(Ip::OutRequests),
        ip_out_discards: ip(Ip::OutDiscards),
        ip_out_no_routes: ip(Ip::OutNoRoutes),
        ip_out_transmits: ip(Ip::OutTransmits),
        ip_ext: ip_mib::extended(net_ns_id),
        ip_in_unknown_protos: narf_net::ip_unknown::count_in(net_ns_id),
        ip_reasm_timeout: reasm.timeout,
        ip_reasm_reqds: reasm.reqds,
        ip_reasm_oks: reasm.oks,
        ip_reasm_fails: reasm.fails,
        ip_frag_oks: frag.oks,
        ip_frag_fails: frag.fails,
        ip_frag_creates: frag.creates,
        // `snmp_seq_show_ipstats`: 1 for a router, 2 for a host.
        ip_forwarding: match all(net_ns_id, Key::Forwarding) {
            0 => 2,
            _ => 1,
        },
        ip_default_ttl: u64::from(narf_net::ip_sysctl::default_ttl(net_ns_id)),
        tcp_rto_algorithm: 1, // 1=other, 2=constant, 3=mil-std-1778, 4=van-jacobson
        tcp_rto_min: 200,
        tcp_rto_max: 120_000,
        tcp_max_conn: -1i64 as u64, // unbounded
        tcp_active_opens: tcp(TcpMib::ActiveOpens),
        tcp_passive_opens: tcp(TcpMib::PassiveOpens),
        tcp_attempt_fails: tcp(TcpMib::AttemptFails),
        tcp_estab_resets: tcp(TcpMib::EstabResets),
        tcp_curr_estab: established as u64,
        tcp_in_segs: tcp(TcpMib::InSegs),
        tcp_out_segs: tcp(TcpMib::OutSegs),
        tcp_retrans_segs: tcp(TcpMib::RetransSegs),
        tcp_in_errs: tcp(TcpMib::InErrs),
        tcp_out_rsts: tcp(TcpMib::OutRsts),
        tcp_in_csum_errors: tcp(TcpMib::InCsumErrors),
        tcp_ext,
    }
}

/// Every `TcpExt` counter TCP keeps has a column in `/proc/net/netstat`.
#[cfg(feature = "kernel-test")]
fn smoke_netstat_has_a_column_per_tcp_counter() -> narf_kernel_test::TestResult {
    use narf_filesystem::procfs::net::has_tcp_ext_column as shown;
    let counters = snmp_adapter(0).tcp_ext;
    if counters.is_empty() || !counters.iter().all(|&(name, _)| shown(name)) {
        return narf_kernel_test::TestResult::Fail("a TcpExt counter has no column in netstat");
    }
    narf_kernel_test::TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/net",
    smoke_netstat_has_a_column_per_tcp_counter
);

/// `/proc/net/snmp` has the counters of the `Tcp` line of its own namespace.
#[cfg(feature = "kernel-test")]
fn smoke_snmp_has_the_tcp_counters_of_a_namespace() -> narf_kernel_test::TestResult {
    use narf_lib::sysctl::{tcp, tcp_mib::TcpMib};
    const NET: u64 = 0x736e_6d71;
    tcp::init_namespace(NET, 0);
    let ctl = tcp::of(NET);
    for (counter, n) in [
        (TcpMib::ActiveOpens, 1),
        (TcpMib::PassiveOpens, 2),
        (TcpMib::AttemptFails, 3),
        (TcpMib::EstabResets, 4),
        (TcpMib::InSegs, 5),
        (TcpMib::OutSegs, 6),
        (TcpMib::RetransSegs, 7),
        (TcpMib::InErrs, 8),
        (TcpMib::OutRsts, 9),
        (TcpMib::InCsumErrors, 10),
    ] {
        ctl.mib.add(counter, n);
    }
    let m = snmp_adapter(NET);
    tcp::remove_namespace(NET);
    let shown = [
        m.tcp_active_opens,
        m.tcp_passive_opens,
        m.tcp_attempt_fails,
        m.tcp_estab_resets,
        m.tcp_in_segs,
        m.tcp_out_segs,
        m.tcp_retrans_segs,
        m.tcp_in_errs,
        m.tcp_out_rsts,
        m.tcp_in_csum_errors,
    ];
    if shown != [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] || m.tcp_curr_estab != 0 {
        return narf_kernel_test::TestResult::Fail("a Tcp counter shows under another name");
    }
    narf_kernel_test::TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/net",
    smoke_snmp_has_the_tcp_counters_of_a_namespace
);

fn tcp6_adapter(net_ns_id: u64) -> alloc::vec::Vec<narf_filesystem::procfs::net::Tcb6Snapshot> {
    narf_net::tcp::core::snapshot6_in(net_ns_id)
        .into_iter()
        .map(tcp_row)
        .chain(narf_userspace::socket::tcp6_loopback_snapshot_in(net_ns_id))
        .collect()
}

#[cfg(feature = "kernel-test")]
fn smoke_proc_tcp_loopback_identity() -> narf_kernel_test::TestResult {
    narf_filesystem::procfs::net::__test_with_tcp_hooks(
        tcp_adapter,
        tcp6_adapter,
        narf_userspace::__test_proc_tcp_loopback_identity,
    )
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("userspace/proc_tcp", smoke_proc_tcp_loopback_identity);

#[cfg(feature = "kernel-test")]
fn smoke_proc_tcp_time_wait_within_the_host() -> narf_kernel_test::TestResult {
    narf_filesystem::procfs::net::__test_with_tcp_hooks(
        tcp_adapter,
        tcp6_adapter,
        narf_userspace::__test_proc_tcp_time_wait_within_the_host,
    )
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "userspace/proc_tcp",
    smoke_proc_tcp_time_wait_within_the_host
);

fn udp6_adapter(
    net_ns_id: u64,
) -> alloc::vec::Vec<narf_filesystem::procfs::net::Udp6SocketSnapshot> {
    narf_userspace::socket::udp6_snapshot_in(net_ns_id)
        .into_iter()
        .map(|u| narf_filesystem::procfs::net::Udp6SocketSnapshot {
            local_addr: u.local_addr,
            local_port: u.local_port,
            remote_addr: u.remote_addr,
            remote_port: u.remote_port,
            state_code: u.state_code,
            tx_queue: u.tx_queue,
            rx_queue: u.rx_queue,
            uid: u.uid,
            inode: u.inode,
            drops: u.drops,
        })
        .collect()
}

#[cfg(all(feature = "kernel-test", feature = "container"))]
fn smoke_proc_net_ipv6_namespaces() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    use narf_net::ipv6::{addrs, route};
    use narf_userspace::namespaces::NetNamespace;

    let first = NetNamespace::new_with_loopback();
    let second = NetNamespace::new_with_loopback();
    let addr = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let cases = [(first.id(), 64, 50), (second.id(), 96, 75)];
    for (id, prefix_len, metric) in cases {
        addrs::add_in(
            id,
            addrs::Ipv6IfAddr {
                iface: "lo".into(),
                addr,
                prefix_len,
                state: addrs::AddrState::Preferred,
                scope: addrs::AddrScope::Global,
                preferred_deadline_ns: u64::MAX,
                valid_deadline_ns: u64::MAX,
                temporary: false,
            },
        );
        route::add_in(
            id,
            route::Route {
                iface: "lo".into(),
                prefix: addr,
                prefix_len: 128,
                gateway: None,
                metric,
                valid_deadline_ns: 0,
                protocol: narf_net::ipv6::route::RTPROT_KERNEL,
                pref: narf_net::ipv6::route::PREF_MEDIUM,
            },
        );
    }
    for (id, prefix_len, metric) in cases {
        let addresses = ipv6_ifaddr_adapter(id);
        let routes = ipv6_route_adapter(id);
        if !matches!(addresses.as_slice(), [row] if row.addr == addr && row.prefix_len == prefix_len)
            || !matches!(routes.as_slice(), [row] if row.dst == addr && row.metric == metric)
        {
            return TestResult::Fail("procfs IPv6 adapter selected the wrong network namespace");
        }
    }
    TestResult::Pass
}
#[cfg(all(feature = "kernel-test", feature = "container"))]
narf_kernel_test::kernel_test_in!("filesystem/procfs/net", smoke_proc_net_ipv6_namespaces);
