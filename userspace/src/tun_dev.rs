// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What connects `/dev/net/tun` (`narf_filesystem::devfs_misc`) to the tun
//! devices of the network stack (`narf_net::tun_pi`).

use narf_filesystem::devfs_misc::{TunHooks, TunMessage};
use narf_net::tun_pi;

/// The hooks that boot installs.
pub fn hooks() -> TunHooks {
    TunHooks {
        set_iff: |name, flags, caller| {
            tun_pi::tun_set_iff(
                name,
                flags,
                &tun_pi::TunCaller {
                    net_ns_id: caller.net_ns_id,
                    net_admin: caller.net_admin,
                    init_net_admin: caller.init_net_admin,
                    euid: caller.euid,
                    in_egroup: caller.in_egroup,
                    ifindex: caller.ifindex,
                    fasync: caller.fasync,
                },
            )
        },
        detach: tun_pi::tun_detach,
        name: tun_pi::tun_name,
        flags: tun_pi::tun_flags,
        features: tun_pi::TUN_GET_FEATURES,
        set_tx_filter: tun_pi::tun_set_tx_filter,
        attach_filter: tun_pi::tun_attach_filter,
        detach_filter: tun_pi::tun_detach_filter,
        get_filter: tun_pi::tun_get_filter,
        set_ebpf: |id, steering, program| {
            let program = match program {
                Some(file) => Some(narf_bpf::socket_filter_from_file(&*file).ok_or(22)?),
                None => None,
            };
            tun_pi::tun_set_ebpf(id, steering, program)
        },
        read: |id, max| {
            let tun_pi::TunRead { bytes, at, zeros } = tun_pi::tun_recv(id, max)?;
            Ok(TunMessage { bytes, at, zeros })
        },
        write_layout: tun_pi::tun_write_layout,
        write: tun_pi::tun_write_parts,
        max_write: tun_pi::TUN_MAX_WRITE,
        set_persist: tun_pi::tun_set_persist,
        set_owner_group: tun_pi::tun_set_owner_group,
        poll: tun_pi::tun_poll,
        set_queue: tun_pi::tun_set_queue,
        set_carrier: tun_pi::tun_set_carrier,
        set_offload: tun_pi::tun_set_offload,
        get_vnet: tun_pi::tun_get_vnet,
        set_vnet: tun_pi::tun_set_vnet,
        set_link: tun_pi::tun_set_link,
        set_debug: tun_pi::tun_set_debug,
        get_sndbuf: tun_pi::tun_get_sndbuf,
        set_sndbuf: tun_pi::tun_set_sndbuf,
        get_hwaddr: tun_pi::tun_get_hwaddr,
        set_hwaddr: tun_pi::tun_set_hwaddr,
        net_ns: tun_pi::tun_net_ns,
    }
}
