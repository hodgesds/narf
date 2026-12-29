// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel side of the USB Wi-Fi module exports (`kabi.rs`,
//! "USB Wi-Fi modules"): the per-device heartbeat a USB function's module
//! drives its executor from, its station interface, and the
//! regulatory-domain record.
//!
//! A PCI module's 1 ms poller and netdev live in its bus device context
//! (`narf_spawn_poller`, `narf_netif_register_with_context`). A USB
//! function's context lives in the USB stack (`narf_bus::module_usb`),
//! which has neither, so this keeps them per `(module, token)` and ties them
//! to that context's liveness, the way module disks are
//! (`module_block`): every use re-checks `context_live`, every entry into
//! module text goes through the module gate (which refuses once the module
//! is no longer Live), and the module-context-retired hook withdraws them
//! when the context goes away.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// Live pollers: `(owner, token, id)`. A later spawn for the same device
/// replaces the entry, which the earlier loop notices before its next run.
static POLLERS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, u64, u64)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Most concurrent USB pollers (one per bound USB function).
const MAX_POLLERS: usize = 64;

fn current(owner: u64, token: u64, id: u64) -> bool {
    POLLERS
        .lock()
        .iter()
        .any(|&(o, t, i)| o == owner && t == token && i == id)
}

fn retire(owner: u64, token: u64, id: u64) {
    POLLERS
        .lock()
        .retain(|&(o, t, i)| !(o == owner && t == token && i == id));
}

/// `narf_usb_spawn_poller`: 0, `-ENODEV` (no live USB context for this
/// owner), or `-ENOSPC`.
pub fn spawn_poller(
    owner: u64,
    token: u64,
    callback: narf_bus::ModuleCallbackFn,
    cookie: u64,
) -> i32 {
    if !narf_bus::module_usb::context_live(owner, token) {
        return -19;
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    {
        let mut pollers = POLLERS.lock();
        pollers.retain(|&(o, t, _)| !(o == owner && t == token));
        if pollers.len() >= MAX_POLLERS {
            return -28;
        }
        pollers.push((owner, token, id));
    }
    let turn = narf_bus::driver_match::module_upcall_turn(owner);
    let task = async move {
        loop {
            let upcall = turn.lock().await;
            if !current(owner, token, id) || !narf_bus::module_usb::context_live(owner, token) {
                retire(owner, token, id);
                return;
            }
            let rc = narf_bus::module_usb::call_module_usb_callback(owner, callback, cookie);
            drop(upcall);
            if rc != 0 {
                retire(owner, token, id);
                return;
            }
            narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
        }
    };
    // On one CPU, like the poller of a PCI module's NIC: it hands received
    // frames to the stack. And like that one not before the initcalls are done.
    narf_scheduler::run_after_initcalls(move || {
        narf_scheduler::spawn_with_spec(task, narf_net::napi::polled_pump_spec());
    });
    0
}

/// One USB function's station interface.
struct UsbNetif {
    owner: u64,
    token: u64,
    name: narf_lib::tcb_arena::TcbString,
    ifindex: u32,
    tx_callback: narf_bus::ModuleTxCtxFn,
}

static NETIFS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<UsbNetif>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// `narf_usb_netif_register_with_context`: register `wlan%d` for the USB
/// function `token` of module `owner`.
pub fn netif_register(
    owner: u64,
    token: u64,
    mac: [u8; 6],
    tx_callback: narf_bus::ModuleTxCtxFn,
) -> Result<u32, i32> {
    if !narf_bus::module_usb::context_live(owner, token) {
        return Err(-19);
    }
    if NETIFS.lock().iter().any(|n| n.token == token) {
        return Err(-16);
    }
    let _setup = narf_net::iface::DriverSetup::begin();
    let name = narf_net::iface::register_with_context("wlan%d", mac, token, netif_tx_bridge);
    narf_net::iface::set_driver_info(&name, "module", None, String::new());
    let Some(ifindex) = narf_net::iface::ifindex_of(&name) else {
        let _ = narf_net::iface::unregister(&name);
        return Err(-5);
    };
    let mut netifs = NETIFS.lock();
    // The context may have gone, or a racing registration won, meanwhile.
    if !narf_bus::module_usb::context_live(owner, token) || netifs.iter().any(|n| n.token == token)
    {
        drop(netifs);
        let _ = narf_net::iface::unregister(&name);
        return Err(-16);
    }
    netifs.push(UsbNetif {
        owner,
        token,
        name: narf_lib::tcb_arena::TcbString::copy_from_str(&name),
        ifindex,
        tx_callback,
    });
    Ok(ifindex)
}

/// The stack's send hook for a USB station interface: into module text
/// only through the lifecycle/domain gate, and only while the context is
/// live.
fn netif_tx_bridge(token: u64, frame: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    // No offload is advertised, as for the bus netif bridge. The optional
    // batching hint and the word that a forwarded frame's checksum is right
    // need no driver work and must not drop ordinary frames.
    let work = narf_net::TxMeta {
        more: false,
        csum_valid: false,
        ..meta
    };
    if work != narf_net::TxMeta::plain() {
        return Err(());
    }
    let (owner, callback) = NETIFS
        .lock()
        .iter()
        .find(|n| n.token == token)
        .map(|n| (n.owner, n.tx_callback))
        .ok_or(())?;
    if !narf_bus::module_usb::context_live(owner, token) {
        return Err(());
    }
    match crate::call_in_module_context(owner, || callback(token, frame.as_ptr(), frame.len())) {
        0 => Ok(()),
        _ => Err(()),
    }
}

/// `narf_usb_netif_rx`.
pub fn netif_rx(owner: u64, token: u64, ifindex: u32, frame: &mut [u8]) -> i32 {
    let Some(name) = NETIFS
        .lock()
        .iter()
        .find(|n| n.owner == owner && n.token == token)
        .map(|n| (n.ifindex, n.name.clone()))
    else {
        return -19;
    };
    if name.0 != ifindex {
        return -22;
    }
    if !narf_bus::module_usb::context_live(owner, token) {
        return -19;
    }
    narf_net::iface::on_rx_frame_from(&name.1, frame);
    0
}

/// `narf_usb_netif_set_ipv4`: stamp the address/gateway/MTU a USB
/// bearer learned out-of-band (MBIM CID_IP_CONFIGURATION_INFO) onto
/// its interface and raise carrier — the module counterpart of the
/// built-in bearer's `set_iface_ipv4` + `set_mtu` +
/// `set_link_metadata` sequence. A zero gateway means none reported;
/// `mtu` 0 leaves the MTU alone.
pub fn netif_set_ipv4(
    owner: u64,
    token: u64,
    ifindex: u32,
    address: [u8; 4],
    gateway: [u8; 4],
    mtu: u32,
) -> i32 {
    let Some(name) = NETIFS
        .lock()
        .iter()
        .find(|n| n.owner == owner && n.token == token)
        .map(|n| (n.ifindex, n.name.clone()))
    else {
        return -19;
    };
    if name.0 != ifindex {
        return -22;
    }
    if !narf_bus::module_usb::context_live(owner, token) {
        return -19;
    }
    narf_net::iface::set_iface_ipv4(&name.1, address, gateway);
    if mtu != 0 {
        narf_net::iface::set_mtu(&name.1, mtu);
    }
    narf_net::iface::set_link_metadata(&name.1, true, None, None);
    0
}

/// A device context went away (the module-context-retired hook): withdraw
/// its interface and stop its poller.
pub fn retire_token(owner: u64, token: u64) {
    let gone: narf_lib::tcb_arena::TcbVec<UsbNetif> = {
        let mut netifs = NETIFS.lock();
        let (gone, kept) = core::mem::take(&mut *netifs)
            .into_iter()
            .partition(|n| n.owner == owner && n.token == token);
        *netifs = kept;
        gone
    };
    for netif in gone {
        let _ = narf_net::iface::unregister(&netif.name);
    }
    POLLERS
        .lock()
        .retain(|&(o, t, _)| !(o == owner && t == token));
}

/// The installed regulatory domain as one NRGD record (header 12 bytes,
/// then 16 bytes per rule at v1 or 20 at v2; see
/// `narf_wireless::reg::parse_policy`). v2 is emitted only when some
/// rule carries a nonzero `dfs_cac_ms`, so v1-only module consumers
/// keep decoding today's domains and fail closed — rather than drop
/// a CAC timeout — on one that has it.
pub fn regdomain_record() -> Result<Vec<u8>, i32> {
    let domain = narf_wireless::reg::db::ensure_snapshot().map_err(|_| -61)?;
    if domain.rules.len() > 64 {
        return Err(-75);
    }
    let v2 = domain.rules.iter().any(|rule| rule.dfs_cac_ms != 0);
    let rule_len = if v2 { 20 } else { 16 };
    let mut out = Vec::with_capacity(12 + rule_len * domain.rules.len());
    out.extend_from_slice(b"NRGD");
    out.extend_from_slice(&[if v2 { 2 } else { 1 }, 0]);
    out.extend_from_slice(&domain.country_code);
    out.extend_from_slice(&(domain.rules.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    for rule in &domain.rules {
        let flags = rule.flags.bits();
        if flags > 0xffff {
            return Err(-75);
        }
        out.extend_from_slice(&rule.freq_start_mhz.to_le_bytes());
        out.extend_from_slice(&rule.freq_end_mhz.to_le_bytes());
        out.extend_from_slice(&rule.max_bandwidth_mhz.to_le_bytes());
        out.push(rule.max_power_dbm as u8);
        out.push(flags as u8);
        out.push((flags >> 8) as u8);
        out.push(0);
        if v2 {
            out.extend_from_slice(&rule.dfs_cac_ms.to_le_bytes());
        }
    }
    Ok(out)
}
