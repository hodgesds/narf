// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pinned control upcalls; no module pointer escapes into the net registry.
use narf_lib::tcb_arena::TcbArc;
type Callback = extern "C" fn(u64, u32, *mut u8, usize) -> i32;
#[derive(Debug)]
struct Transport {
    owner: u64,
    token: u64,
    ifindex: u32,
    callback: Callback,
}
impl narf_net::nic_wire::Transport for Transport {
    fn request(&self, op: u32, data: &mut [u8]) -> Result<(), i32> {
        let pm = crate::device_pm::lookup(self.owner, self.token).ok_or(19)?;
        pm.access(|| {
            let name =
                narf_bus::driver_match::module_netif_name(self.owner, self.token, self.ifindex)
                    .ok_or(19)?;
            let rc = crate::call_in_module_context(self.owner, || {
                if !narf_bus::module_device_live(self.owner, self.token) {
                    return -19;
                }
                (self.callback)(self.token, op, data.as_mut_ptr(), data.len())
            });
            if rc < 0 {
                return Err(-rc);
            }
            if op == narf_net::nic_protocol::CONFIGURE {
                let flags = narf_net::nic_protocol::get(data, 12);
                narf_net::iface::set_offloads(
                    &name,
                    narf_net::OffloadCapabilities {
                        tx_checksum: flags & 1 != 0,
                        rx_checksum: false,
                        max_tso_bytes: if flags & 2 != 0 { 16384 } else { 0 },
                        vlan_insert: true,
                        ..narf_net::OffloadCapabilities::NONE
                    },
                );
            }
            Ok(())
        })
    }
}
pub fn register(owner: u64, token: u64, ifindex: u32, callback: Callback) -> i32 {
    if !narf_bus::driver_match::module_netif_has_metadata(owner, token, ifindex) {
        return -95;
    }
    let Some(name) = narf_bus::driver_match::module_netif_name(owner, token, ifindex) else {
        return -19;
    };
    if crate::device_pm::lookup(owner, token).is_none() {
        return -19;
    }
    if !narf_net::iface::set_device_control(
        &name,
        TcbArc::new(narf_net::nic_wire::Control(Transport {
            owner,
            token,
            ifindex,
            callback,
        })),
    ) {
        return -19;
    }
    // Registration requires the metadata TX ABI and RTL8125 default MTU.
    narf_net::iface::set_offloads(
        &name,
        narf_net::OffloadCapabilities {
            tx_checksum: true,
            rx_checksum: false,
            max_tso_bytes: 16384,
            vlan_insert: true,
            ..narf_net::OffloadCapabilities::NONE
        },
    );
    0
}
