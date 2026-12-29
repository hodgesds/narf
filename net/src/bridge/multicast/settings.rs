// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The settings of multicast that a bridge and its ports have, by the attribute of a link
//! request (`br_policy`, `br_changelink` of v7.4) that each is, whether it comes over
//! netlink or from a file.

use super::state::{State, ROUTER_TEMP_QUERY};
use super::Mdb;
use crate::bridge as br;
use crate::iface::DevUid;

/// `BR_MCAST_DEFAULT_EHT_HOSTS_LIMIT`.
pub(super) const HOSTS_DEFAULT: u32 = 512;
/// `BR_MULTICAST_DEFAULT_HASH_MAX`.
pub(crate) const HASH_MAX_DEFAULT: u32 = 4096;
/// `RHT_ELASTICITY`.
const HASH_ELASTICITY: u64 = 16;
/// `BR_MULTICAST_QUERY_INTVL_MIN`, `BR_MULTICAST_QUERY_INTVL_MAX`, which are those of
/// `BR_MULTICAST_STARTUP_QUERY_INTVL` too.
const QUERY_INTERVALS_MS: (u64, u64) = (1_000, 86_400_000);
/// A tick of `USER_HZ`.
const TICK_MS: u64 = 10;

/// The part of `struct net_bridge_mcast` that is set (`br_multicast_ctx_init`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Settings {
    /// `BROPT_MULTICAST_ENABLED`.
    pub(crate) snooping: bool,
    pub(super) querier: bool,
    pub(super) router: u8,
    /// `BROPT_MULTICAST_QUERY_USE_IFADDR`.
    pub(super) use_ifaddr: bool,
    pub(super) stats: bool,
    pub(super) hash_max: u32,
    pub(super) last_member_count: u32,
    pub(super) startup_query_count: u32,
    pub(super) last_member_ms: u64,
    pub(super) membership_ms: u64,
    pub(super) querier_ms: u64,
    pub(super) query_ms: u64,
    pub(super) query_response_ms: u64,
    pub(super) startup_query_ms: u64,
    pub(super) igmp_version: u8,
    pub(super) mld_version: u8,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            snooping: true,
            querier: false,
            router: ROUTER_TEMP_QUERY,
            use_ifaddr: false,
            stats: false,
            hash_max: HASH_MAX_DEFAULT,
            last_member_count: 2,
            startup_query_count: 2,
            last_member_ms: 1_000,
            membership_ms: 260_000,
            querier_ms: 255_000,
            query_ms: 125_000,
            query_response_ms: 10_000,
            startup_query_ms: 125_000 / 4,
            igmp_version: 2,
            mld_version: 1,
        }
    }
}

/// The attributes in the order in which a request sets them, each with its size.
pub(crate) const ATTRIBUTES: &[(u16, usize)] = &[
    (br::IFLA_BR_MCAST_ROUTER, 1),
    (br::IFLA_BR_MCAST_SNOOPING, 1),
    (br::IFLA_BR_MCAST_QUERY_USE_IFADDR, 1),
    (br::IFLA_BR_MCAST_QUERIER, 1),
    (br::IFLA_BR_MCAST_HASH_ELASTICITY, 4),
    (br::IFLA_BR_MCAST_HASH_MAX, 4),
    (br::IFLA_BR_MCAST_LAST_MEMBER_CNT, 4),
    (br::IFLA_BR_MCAST_STARTUP_QUERY_CNT, 4),
    (br::IFLA_BR_MCAST_LAST_MEMBER_INTVL, 8),
    (br::IFLA_BR_MCAST_MEMBERSHIP_INTVL, 8),
    (br::IFLA_BR_MCAST_QUERIER_INTVL, 8),
    (br::IFLA_BR_MCAST_QUERY_INTVL, 8),
    (br::IFLA_BR_MCAST_QUERY_RESPONSE_INTVL, 8),
    (br::IFLA_BR_MCAST_STARTUP_QUERY_INTVL, 8),
    (br::IFLA_BR_MCAST_STATS_ENABLED, 1),
    (br::IFLA_BR_MCAST_IGMP_VERSION, 1),
    (br::IFLA_BR_MCAST_MLD_VERSION, 1),
];

impl Settings {
    /// `br_multicast_lmqt`: how long the last members of a group are waited for.
    pub(super) fn last_member_total_ms(&self) -> u64 {
        let count = u64::from(self.last_member_count);
        self.last_member_ms.saturating_mul(count)
    }

    /// The value of the attribute `kind`, times in ticks of `USER_HZ`.
    pub(crate) fn get(&self, kind: u16) -> Option<u64> {
        Some(match kind {
            br::IFLA_BR_MCAST_ROUTER => self.router.into(),
            br::IFLA_BR_MCAST_SNOOPING => self.snooping.into(),
            br::IFLA_BR_MCAST_QUERY_USE_IFADDR => self.use_ifaddr.into(),
            br::IFLA_BR_MCAST_QUERIER => self.querier.into(),
            br::IFLA_BR_MCAST_HASH_ELASTICITY => HASH_ELASTICITY,
            br::IFLA_BR_MCAST_HASH_MAX => self.hash_max.into(),
            br::IFLA_BR_MCAST_LAST_MEMBER_CNT => self.last_member_count.into(),
            br::IFLA_BR_MCAST_STARTUP_QUERY_CNT => self.startup_query_count.into(),
            br::IFLA_BR_MCAST_LAST_MEMBER_INTVL => self.last_member_ms / TICK_MS,
            br::IFLA_BR_MCAST_MEMBERSHIP_INTVL => self.membership_ms / TICK_MS,
            br::IFLA_BR_MCAST_QUERIER_INTVL => self.querier_ms / TICK_MS,
            br::IFLA_BR_MCAST_QUERY_INTVL => self.query_ms / TICK_MS,
            br::IFLA_BR_MCAST_QUERY_RESPONSE_INTVL => self.query_response_ms / TICK_MS,
            br::IFLA_BR_MCAST_STARTUP_QUERY_INTVL => self.startup_query_ms / TICK_MS,
            br::IFLA_BR_MCAST_STATS_ENABLED => self.stats.into(),
            br::IFLA_BR_MCAST_IGMP_VERSION => self.igmp_version.into(),
            br::IFLA_BR_MCAST_MLD_VERSION => self.mld_version.into(),
            _ => return None,
        })
    }
}

impl State {
    fn configure_setting(&mut self, kind: u16, value: u64) -> Result<(), i32> {
        // `clock_t_to_jiffies`.
        let time_ms = value.saturating_mul(TICK_MS);
        let interval_ms = time_ms.clamp(QUERY_INTERVALS_MS.0, QUERY_INTERVALS_MS.1);
        match kind {
            br::IFLA_BR_MCAST_ROUTER => {
                let kind = u8::try_from(value).map_err(|_| br::EINVAL)?;
                if !self.set_router(kind) {
                    return Err(br::EINVAL);
                }
            }
            br::IFLA_BR_MCAST_SNOOPING => self.set_snooping(value != 0),
            br::IFLA_BR_MCAST_QUERY_USE_IFADDR => self.set.use_ifaddr = value != 0,
            br::IFLA_BR_MCAST_QUERIER => self.set_querier(value != 0),
            br::IFLA_BR_MCAST_HASH_ELASTICITY => {}
            br::IFLA_BR_MCAST_HASH_MAX => self.set.hash_max = value as u32,
            br::IFLA_BR_MCAST_LAST_MEMBER_CNT => self.set.last_member_count = value as u32,
            br::IFLA_BR_MCAST_STARTUP_QUERY_CNT => self.set.startup_query_count = value as u32,
            br::IFLA_BR_MCAST_LAST_MEMBER_INTVL => self.set.last_member_ms = time_ms,
            br::IFLA_BR_MCAST_MEMBERSHIP_INTVL => self.set.membership_ms = time_ms,
            br::IFLA_BR_MCAST_QUERIER_INTVL => self.set.querier_ms = time_ms,
            br::IFLA_BR_MCAST_QUERY_INTVL => self.set.query_ms = interval_ms,
            br::IFLA_BR_MCAST_QUERY_RESPONSE_INTVL => self.set.query_response_ms = time_ms,
            br::IFLA_BR_MCAST_STARTUP_QUERY_INTVL => self.set.startup_query_ms = interval_ms,
            br::IFLA_BR_MCAST_STATS_ENABLED => self.set.stats = value != 0,
            br::IFLA_BR_MCAST_IGMP_VERSION if matches!(value, 2 | 3) => {
                self.set.igmp_version = value as u8;
            }
            br::IFLA_BR_MCAST_MLD_VERSION if matches!(value, 1 | 2) => {
                self.set.mld_version = value as u8;
            }
            _ => return Err(br::EINVAL),
        }
        Ok(())
    }
}

/// What a port has of `struct net_bridge_mcast_port` for those who ask.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PortSettings {
    pub(crate) router: u8,
    pub(crate) groups: u32,
    pub(crate) groups_max: u32,
    pub(crate) hosts: u32,
    pub(crate) hosts_max: u32,
}

impl Mdb {
    /// `br_multicast_set_router` and on: the attribute `kind` is `value`, a time being in
    /// ticks of `USER_HZ`. Not with the lock of the bridges held.
    pub(crate) fn configure_setting(&self, kind: u16, value: u64) -> Result<(), i32> {
        let done = self.now(|state| state.configure_setting(kind, value));
        self.settle();
        done
    }

    pub(crate) fn settings(&self) -> Settings {
        self.state.lock().set
    }

    /// The attributes of a port: `IFLA_BRPORT_MULTICAST_ROUTER`,
    /// `IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT` and `IFLA_BRPORT_MCAST_MAX_GROUPS`.
    pub(crate) fn configure_port(&self, port: DevUid, kind: u16, value: u32) -> Result<(), i32> {
        self.now(|state| {
            if kind == br::port::IFLA_BRPORT_MULTICAST_ROUTER {
                let router = u8::try_from(value).map_err(|_| br::EINVAL)?;
                let done = state.set_port_router(port, router).ok_or(br::ENODEV)?;
                return if done { Ok(()) } else { Err(br::EINVAL) };
            }
            let context = state.context_mut(port).ok_or(br::ENODEV)?;
            match kind {
                // `br_multicast_eht_set_hosts_limit`.
                br::port::IFLA_BRPORT_MCAST_EHT_HOSTS_LIMIT if value != 0 => {
                    context.hosts_max = value;
                }
                br::port::IFLA_BRPORT_MCAST_MAX_GROUPS => context.groups_max = value,
                _ => return Err(br::EINVAL),
            }
            Ok(())
        })
    }

    pub(crate) fn port_settings(&self, port: DevUid) -> Option<PortSettings> {
        let state = self.state.lock();
        state.context(port).map(|p| PortSettings {
            router: p.router,
            groups: p.groups,
            groups_max: p.groups_max,
            hosts: p.hosts,
            hosts_max: p.hosts_max,
        })
    }
}
