// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2025 Valve Corporation.
// Linux sources for portions of this file:
// - kernel/power/em_netlink.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/kernel/power/em_netlink.c
//   Original author: Changwoo Min
// - include/uapi/linux/dev_energymodel.h
//   ((GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/include/uapi/linux/dev_energymodel.h
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28.

//! The generic netlink family `dev-energymodel` (Linux
//! `kernel/power/em_netlink.c`): it lists the performance domains and the table
//! of each, and its group `event` hears of new and changed ones.
//!
//! In Linux a dump whose domains do not fit one message block starts over with
//! the first one each time. Here it goes on where it stopped.

use alloc::vec::Vec;

use narf_net::netlink_generic::{
    publish_event, register_dump_handler, register_family, DumpSkb, GenlFamily, GenlMulticastGroup,
    GenlOperation, GenlReply, NetlinkCallback, RequestContext,
};

use super::{Domain, PerfState, DOMAINS};

/// The family id that NARF gives it. Programs ask for it by name.
pub const DEV_ENERGYMODEL_GENL_ID: u16 = 0x1D;
pub const DEV_ENERGYMODEL_FAMILY_NAME: &str = "dev-energymodel";
pub const DEV_ENERGYMODEL_FAMILY_VERSION: u8 = 1;
/// The number that NARF gives the group `event`.
pub const DEV_ENERGYMODEL_NLGRP_EVENT: u32 = 44;

pub const DEV_ENERGYMODEL_CMD_GET_PERF_DOMAINS: u8 = 1;
pub const DEV_ENERGYMODEL_CMD_GET_PERF_TABLE: u8 = 2;
pub const DEV_ENERGYMODEL_CMD_PERF_DOMAIN_CREATED: u8 = 3;
pub const DEV_ENERGYMODEL_CMD_PERF_DOMAIN_UPDATED: u8 = 4;

pub const DEV_ENERGYMODEL_A_PERF_DOMAIN_PERF_DOMAIN_ID: u16 = 2;
pub const DEV_ENERGYMODEL_A_PERF_DOMAIN_FLAGS: u16 = 3;
pub const DEV_ENERGYMODEL_A_PERF_DOMAIN_CPUS: u16 = 4;

pub const DEV_ENERGYMODEL_A_PERF_TABLE_PERF_DOMAIN_ID: u16 = 1;
pub const DEV_ENERGYMODEL_A_PERF_TABLE_PERF_STATE: u16 = 2;

pub const DEV_ENERGYMODEL_A_PERF_STATE_PERFORMANCE: u16 = 2;
pub const DEV_ENERGYMODEL_A_PERF_STATE_FREQUENCY: u16 = 3;
pub const DEV_ENERGYMODEL_A_PERF_STATE_POWER: u16 = 4;
pub const DEV_ENERGYMODEL_A_PERF_STATE_COST: u16 = 5;
pub const DEV_ENERGYMODEL_A_PERF_STATE_FLAGS: u16 = 6;

/// `NLA_F_NESTED`.
const NLA_F_NESTED: u16 = 1 << 15;
const GENL_CMD_CAP_DO: u32 = 1 << 1;
const GENL_CMD_CAP_DUMP: u32 = 1 << 2;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

/// `dev_energymodel_nl_ops`.
static OPERATIONS: &[GenlOperation] = &[
    GenlOperation {
        command: DEV_ENERGYMODEL_CMD_GET_PERF_DOMAINS,
        flags: GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
    },
    GenlOperation {
        command: DEV_ENERGYMODEL_CMD_GET_PERF_TABLE,
        flags: GENL_CMD_CAP_DO,
    },
];

/// `dev_energymodel_nl_mcgrps`.
static GROUPS: &[GenlMulticastGroup] = &[GenlMulticastGroup {
    name: "event",
    id: DEV_ENERGYMODEL_NLGRP_EVENT,
}];

/// `em_netlink_init`. Again does nothing.
pub(super) fn register() {
    let registered = register_family(GenlFamily {
        id: DEV_ENERGYMODEL_GENL_ID,
        name: DEV_ENERGYMODEL_FAMILY_NAME,
        version: DEV_ENERGYMODEL_FAMILY_VERSION,
        max_attr: 0,
        operations: OPERATIONS,
        groups: GROUPS,
        handler: handle,
    });
    if registered {
        let _ = register_dump_handler(
            DEV_ENERGYMODEL_GENL_ID,
            DEV_ENERGYMODEL_CMD_GET_PERF_DOMAINS,
            dump_domains,
        );
    }
}

/// `nla_put`.
fn put(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(body.len().next_multiple_of(4), 0);
}

/// `nla_put_u64_64bit`, which pads nothing on a 64-bit machine.
fn put_u64(body: &mut Vec<u8>, kind: u16, value: u64) {
    put(body, kind, &value.to_ne_bytes());
}

/// `__em_nl_get_pd`.
fn fill_domain(domain: &Domain) -> Vec<u8> {
    let mut body = Vec::new();
    put(
        &mut body,
        DEV_ENERGYMODEL_A_PERF_DOMAIN_PERF_DOMAIN_ID,
        &domain.id.to_ne_bytes(),
    );
    put_u64(&mut body, DEV_ENERGYMODEL_A_PERF_DOMAIN_FLAGS, domain.flags);
    for cpu in domain.model.cpus.iter() {
        put_u64(&mut body, DEV_ENERGYMODEL_A_PERF_DOMAIN_CPUS, cpu as u64);
    }
    body
}

fn fill_state(state: &PerfState) -> Vec<u8> {
    let mut body = Vec::new();
    for (kind, value) in [
        (DEV_ENERGYMODEL_A_PERF_STATE_PERFORMANCE, state.performance),
        (DEV_ENERGYMODEL_A_PERF_STATE_FREQUENCY, state.frequency),
        (DEV_ENERGYMODEL_A_PERF_STATE_POWER, state.power),
        (DEV_ENERGYMODEL_A_PERF_STATE_COST, state.cost),
        // `EM_PERF_STATE_INEFFICIENT` is bit 0.
        (
            DEV_ENERGYMODEL_A_PERF_STATE_FLAGS,
            u64::from(state.inefficient),
        ),
    ] {
        put_u64(&mut body, kind, value);
    }
    body
}

/// `__em_nl_get_pd_table`.
fn fill_table(domain: &Domain) -> Vec<u8> {
    let mut body = Vec::new();
    put(
        &mut body,
        DEV_ENERGYMODEL_A_PERF_TABLE_PERF_DOMAIN_ID,
        &domain.id.to_ne_bytes(),
    );
    for state in domain.model.states.iter() {
        put(
            &mut body,
            DEV_ENERGYMODEL_A_PERF_TABLE_PERF_STATE | NLA_F_NESTED,
            &fill_state(state),
        );
    }
    body
}

/// The value of attribute `kind`, a `NLA_U32`.
fn requested_id(mut attrs: &[u8], kind: u16) -> Option<u32> {
    let mut id = None;
    while let Some((header, _)) = attrs.split_first_chunk::<4>() {
        let len = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        // Without `NLA_F_NESTED` and `NLA_F_NET_BYTEORDER`.
        let of = u16::from_ne_bytes([header[2], header[3]]) & 0x3fff;
        let value = attrs.get(4..len)?;
        if of == kind {
            id = Some(u32::from_ne_bytes(value.try_into().ok()?));
        }
        attrs = attrs.get(len.next_multiple_of(4)..).unwrap_or(&[]);
    }
    id
}

/// `dev_energymodel_nl_get_perf_domains_doit` and
/// `dev_energymodel_nl_get_perf_table_doit`.
fn handle(command: u8, attrs: &[u8], _dump: bool) -> Result<Vec<GenlReply>, i32> {
    let (kind, fill): (u16, fn(&Domain) -> Vec<u8>) = match command {
        DEV_ENERGYMODEL_CMD_GET_PERF_DOMAINS => {
            (DEV_ENERGYMODEL_A_PERF_DOMAIN_PERF_DOMAIN_ID, fill_domain)
        }
        DEV_ENERGYMODEL_CMD_GET_PERF_TABLE => {
            (DEV_ENERGYMODEL_A_PERF_TABLE_PERF_DOMAIN_ID, fill_table)
        }
        _ => return Err(EOPNOTSUPP),
    };
    let id = requested_id(attrs, kind).ok_or(EINVAL)?;
    let domains = DOMAINS.lock();
    let domain = domains.iter().find(|domain| domain.id == id);
    let attrs = fill(domain.ok_or(EINVAL)?);
    Ok(alloc::vec![GenlReply { command, attrs }])
}

/// `dev_energymodel_nl_get_perf_domains_dumpit`, from the domain that
/// `cb->args[0]` counts to.
fn dump_domains(
    command: u8,
    _: &[u8],
    skb: &mut DumpSkb<'_>,
    cb: &mut NetlinkCallback,
    _: RequestContext<'_>,
) -> Result<(), i32> {
    let none = NetlinkCallback::default();
    loop {
        let at = usize::try_from(cb.args[0]).unwrap_or(usize::MAX);
        let attrs = DOMAINS.lock().get(at).map(fill_domain);
        let Some(attrs) = attrs else {
            return Ok(());
        };
        if !skb.put(&none, &GenlReply { command, attrs }, false) {
            return Ok(());
        }
        cb.args[0] += 1;
    }
}

/// `__em_notify_pd_table`: tell the group `event` of `domain`.
pub(super) fn notify(command: u8, domain: &Domain) {
    let attrs = fill_table(domain);
    publish_event(
        DEV_ENERGYMODEL_GENL_ID,
        DEV_ENERGYMODEL_NLGRP_EVENT,
        0,
        GenlReply { command, attrs },
    );
}
