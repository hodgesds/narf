// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/vsock/{ns_mode, child_ns_mode}` over `narf_net::alt_proto`
//! (Linux `net/vmw_vsock/af_vsock.c` `vsock_table`), for the network namespace
//! of the calling task.

use alloc::string::String;

use narf_filesystem::procfs::sys::{register_sysctl, SysctlEntry};
use narf_filesystem::FsError;
use narf_net::alt_proto::{self, VsockNetMode};

use crate::socket::proc_sockets::current_net_ns_id;

fn show(mode: VsockNetMode) -> String {
    String::from(match mode {
        VsockNetMode::Global => "global\n",
        VsockNetMode::Local => "local\n",
    })
}

/// `vsock_net_child_mode_string`.
fn set_child_mode(value: &str) -> Result<(), FsError> {
    // `proc_dostring` takes the first line.
    let mode = match value.split('\n').next() {
        Some("global") => VsockNetMode::Global,
        Some("local") => VsockNetMode::Local,
        _ => return Err(FsError::InvalidData),
    };
    alt_proto::set_vsock_child_mode(current_net_ns_id(), mode).map_err(|errno| match errno {
        16 => FsError::Busy,
        _ => FsError::OperationNotPermitted,
    })
}

/// Install the files (from `init_per_task_state`, which runs at boot and in
/// the kernel-test harness).
pub(crate) fn install() {
    register_sysctl(SysctlEntry {
        path: "net/vsock/ns_mode",
        read: || show(alt_proto::vsock_net_modes(current_net_ns_id()).0),
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "net/vsock/child_ns_mode",
        read: || show(alt_proto::vsock_net_modes(current_net_ns_id()).1),
        write: Some(set_child_mode),
        perms: 0o644,
    });
}
