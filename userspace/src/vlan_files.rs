// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/net/vlan/config` and `/proc/net/vlan/<dev>` over `narf_net::vlan`
//! (Linux `net/8021q/vlanproc.c`: `vlan_proc_init` creates `config`,
//! `vlan_proc_add_dev` / `vlan_proc_rem_dev` one file per VLAN device, all
//! mode 0600).

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// `/proc/net/vlan/<dev>` (`vlandev_seq_show`).
#[derive(Debug)]
struct VlanDevFile {
    name: String,
}

impl narf_filesystem::procfs::ProcFile for VlanDevFile {
    fn read(&self) -> Vec<u8> {
        narf_net::vlan::proc_dev_show(&self.name).into_bytes()
    }
    /// The file is in the `proc_net` of the device's namespace.
    fn net_ns_id(&self) -> Option<u64> {
        narf_net::iface::net_ns_of(&self.name)
    }
    /// `proc_create_single_data(name, S_IFREG | 0600, ...)`.
    fn perms(&self) -> u16 {
        0o600
    }
}

/// `vlan_seq_show` for the namespace the reader's table is bound to.
fn render_config(net_ns_id: u64) -> Vec<u8> {
    narf_net::vlan::proc_config_show(net_ns_id).into_bytes()
}

fn add_dev(name: &str) {
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    narf_filesystem::procfs::register_proc(
        &format!("net/vlan/{name}"),
        Arc::new(VlanDevFile {
            name: String::from(name),
        }),
    );
}

fn remove_dev(name: &str) {
    narf_filesystem::procfs::unregister_proc(&format!("net/vlan/{name}"));
}

/// `vlan_proc_init` (from `init_per_task_state`, which runs at boot and in
/// the kernel-test harness) and the per-device hooks.
pub(crate) fn install() {
    narf_filesystem::procfs::net::register_private_table("net/vlan/config", render_config);
    narf_net::vlan::install_proc_hooks(add_dev, remove_dev);
}
