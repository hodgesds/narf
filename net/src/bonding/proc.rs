// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/net/bonding/<bond>` (`drivers/net/bonding/bond_procfs.c`). The
//! frame crate owns the proc registry and installs the two hooks.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;

use narf_lib::sync::IrqSafeSpinLock;

use super::options::{opt_val_name, Opt};
use super::{
    bond_by_name, BondDev, BondState, Slave, BONDS, BOND_FOM_NONE, BOND_LINK_BACK, BOND_LINK_DOWN,
    BOND_LINK_FAIL, BOND_LINK_UP, BOND_MODE_8023AD, BOND_MODE_ACTIVEBACKUP, BOND_MODE_ALB,
    BOND_MODE_BROADCAST, BOND_MODE_ROUNDROBIN, BOND_MODE_TLB, BOND_MODE_XOR,
};
use crate::iface::LinkDuplex;

/// What adds the file of a bond, by name and network namespace, and what
/// removes it.
type ProcHooks = (fn(&str, u64), fn(&str));
static PROC_HOOKS: IrqSafeSpinLock<Option<ProcHooks>> = IrqSafeSpinLock::new(None);

/// Install the `/proc/net/bonding/<bond>` add / remove hooks, and add files
/// for bonds that already exist.
pub fn install_proc_hooks(add: fn(&str, u64), remove: fn(&str)) {
    *PROC_HOOKS.lock() = Some((add, remove));
    let bonds: Vec<Arc<BondDev>> = BONDS.lock().clone();
    for bond in bonds {
        if let Some(dev) = bond.dev() {
            add(&bond.name, dev.net_ns_id);
        }
    }
}

/// `bond_create_proc_entry`, in the `proc_net` of the bond's namespace.
pub(super) fn proc_add_dev(name: &str, net_ns_id: u64) {
    let hooks = *PROC_HOOKS.lock();
    if let Some((add, _)) = hooks {
        add(name, net_ns_id);
    }
}

/// `bond_remove_proc_entry`.
pub(super) fn proc_rem_dev(name: &str) {
    let hooks = *PROC_HOOKS.lock();
    if let Some((_, remove)) = hooks {
        remove(name);
    }
}

/// `bond_mode_name`.
fn mode_name(mode: u8) -> &'static str {
    match mode {
        BOND_MODE_ROUNDROBIN => "load balancing (round-robin)",
        BOND_MODE_ACTIVEBACKUP => "fault-tolerance (active-backup)",
        BOND_MODE_XOR => "load balancing (xor)",
        BOND_MODE_BROADCAST => "fault-tolerance (broadcast)",
        BOND_MODE_8023AD => "IEEE 802.3ad Dynamic link aggregation",
        BOND_MODE_TLB => "transmit load balancing",
        BOND_MODE_ALB => "adaptive load balancing",
        _ => "unknown",
    }
}

/// `bond_slave_link_status`.
fn link_status(link: u8) -> &'static str {
    match link {
        BOND_LINK_UP => "up",
        BOND_LINK_FAIL => "going down",
        BOND_LINK_DOWN => "down",
        BOND_LINK_BACK => "going back",
        _ => "unknown",
    }
}

/// `bond_info_seq_show`: `/proc/net/bonding/<bond>`.
pub fn proc_dev_show(name: &str) -> String {
    let mut out = String::new();
    let Some(bond) = bond_by_name(name) else {
        return out;
    };
    let carrier = bond.dev().is_some_and(|d| d.carrier);
    let _ = writeln!(out, "Ethernet Channel Bonding Driver: v5.4.0\n");
    let s = bond.state.lock();
    let _ = show_master(&mut out, &s, carrier);
    for slave in &s.slaves {
        let _ = show_slave(&mut out, slave);
    }
    out
}

/// `bond_info_show_master`.
fn show_master(out: &mut String, s: &BondState, carrier: bool) -> core::fmt::Result {
    let p = &s.params;
    write!(out, "Bonding Mode: {}", mode_name(p.mode))?;
    if p.mode == BOND_MODE_ACTIVEBACKUP && p.fail_over_mac != BOND_FOM_NONE {
        let policy = opt_val_name(Opt::FailOverMac, p.fail_over_mac.into());
        write!(out, " (fail_over_mac {policy})")?;
    }
    writeln!(out)?;
    // `bond_mode_uses_xmit_hash`.
    if matches!(p.mode, BOND_MODE_8023AD | BOND_MODE_XOR) || (p.is_lb() && p.tlb_dynamic_lb == 0) {
        let policy = opt_val_name(Opt::XmitHash, p.xmit_policy.into());
        writeln!(out, "Transmit Hash Policy: {policy} ({})", p.xmit_policy)?;
    }
    if p.uses_primary() {
        match s.slave_name(s.primary) {
            Some(name) => {
                let policy = opt_val_name(Opt::PrimaryReselect, p.primary_reselect.into());
                writeln!(out, "Primary Slave: {name} (primary_reselect {policy})")?;
            }
            None => writeln!(out, "Primary Slave: None")?,
        }
        let active = s.slave_name(s.curr_active);
        let active = active.as_deref().unwrap_or("None");
        writeln!(out, "Currently Active Slave: {active}")?;
    }
    writeln!(out, "MII Status: {}", if carrier { "up" } else { "down" })?;
    writeln!(out, "MII Polling Interval (ms): {}", p.miimon)?;
    writeln!(out, "Up Delay (ms): {}", p.delay_ms(p.updelay))?;
    writeln!(out, "Down Delay (ms): {}", p.delay_ms(p.downdelay))?;
    writeln!(
        out,
        "Peer Notification Delay (ms): {}",
        p.delay_ms(p.peer_notif_delay)
    )
}

/// `bond_info_show_slave`.
fn show_slave(out: &mut String, slave: &Slave) -> core::fmt::Result {
    writeln!(out, "\nSlave Interface: {}", slave.ifname())?;
    writeln!(out, "MII Status: {}", link_status(slave.link))?;
    match slave.speed {
        Some(speed) => writeln!(out, "Speed: {speed} Mbps")?,
        None => writeln!(out, "Speed: Unknown")?,
    }
    let duplex = match slave.duplex {
        Some(LinkDuplex::Full) => "full",
        Some(LinkDuplex::Half) => "half",
        None => "Unknown",
    };
    writeln!(out, "Duplex: {duplex}")?;
    writeln!(out, "Link Failure Count: {}", slave.link_failure_count)?;
    let m = slave.perm_hwaddr;
    writeln!(
        out,
        "Permanent HW addr: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )?;
    writeln!(out, "Slave queue ID: {}", slave.queue_id)
}
