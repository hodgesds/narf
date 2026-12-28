// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/thunderbolt/nhi.c (GPL-2.0): nhi_suspend_noirq.
// - drivers/thunderbolt/tb.c (GPL-2.0): tb_suspend_noirq.
// - drivers/thunderbolt/switch.c (GPL-2.0): tb_switch_suspend.
// - drivers/thunderbolt/usb4.c (GPL-2.0): usb4_switch_set_wake,
//   usb4_switch_set_sleep.
// Linux kernel credits: see LICENSES.md.

//! The connection manager and its host controller in a system sleep.
//!
//! The PCI bus puts the host controller into D3, where its registers do not
//! answer. So each domain's task parks first: it tells the routers to sleep,
//! stops the control rings and the interrupts, and touches nothing until the
//! resume. Then it brings the controller up again and goes on.
//!
//! This is work for a task, so it runs ahead of the device phases, as an
//! [`AsyncSystemPm`]. A domain with live tunnels or a logged-in XDomain link
//! does not park: devices still work over them. The handler in `pm.rs`
//! refuses that sleep, and any other one with a domain that is awake.

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::DevicePmError;
use narf_power::system_pm::{AsyncSystemPm, SystemPmFuture};

use super::cm::{route_depth, CfgSpace};
use super::control::{Config, Control, Link};
use super::ring::Error;
use super::topology::{wait_bit, Domain, ResumeRecovery, Router};

/// How long the domains get to park. A scan of the fabric may be under way.
const PARK_MS: u64 = 10_000;
/// How often a parked domain looks whether the system is awake again.
const PARKED_POLL_MS: u64 = 20;

const ROUTER_CS_5: u16 = 5;
const ROUTER_CS_5_SLP: u32 = 1 << 0;
const ROUTER_CS_5_WOP: u32 = 1 << 1;
const ROUTER_CS_5_WOU: u32 = 1 << 2;
const ROUTER_CS_5_WOD: u32 = 1 << 3;
const ROUTER_CS_6: u16 = 6;
const ROUTER_CS_6_SLPR: u32 = 1 << 0;
const PORT_CS_19: u16 = 0x13;
const PORT_CS_19_PC: u32 = 1 << 3;
const PORT_CS_19_WOC: u32 = 1 << 16;
const PORT_CS_19_WOD: u32 = 1 << 17;
const PORT_CS_19_WOU4: u32 = 1 << 18;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    Awake,
    /// The task is to park.
    Requested,
    /// It has parked, and the controller may lose power.
    Parked,
}

/// The domains with a running task.
static DOMAINS: IrqSafeSpinLock<Vec<(u32, Phase)>> = IrqSafeSpinLock::new(Vec::new());

/// A domain's task, from before it touches the controller until it has shut it
/// down.
#[derive(Debug)]
pub(crate) struct Attached(u32);

impl Attached {
    pub(crate) fn new(id: u32) -> Self {
        DOMAINS.lock().push((id, Phase::Awake));
        Self(id)
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        DOMAINS.lock().retain(|(id, _)| *id != self.0);
    }
}

fn phase(id: u32) -> Phase {
    let domains = DOMAINS.lock();
    let found = domains.iter().find(|(domain, _)| *domain == id);
    found.map_or(Phase::Awake, |(_, phase)| *phase)
}

/// `Requested` becomes `next`, unless the sleep was called off meanwhile.
fn answer(id: u32, next: Phase) {
    let mut domains = DOMAINS.lock();
    if let Some((_, phase)) = domains.iter_mut().find(|(domain, _)| *domain == id) {
        if *phase == Phase::Requested {
            *phase = next;
        }
    }
}

/// Whether the domain's task is to call [`park`] or [`decline`].
pub(crate) fn requested(id: u32) -> bool {
    phase(id) == Phase::Requested
}

/// The domain cannot park now.
pub(crate) fn decline(id: u32) {
    answer(id, Phase::Awake);
}

/// Whether every domain has parked, or its task has ended.
pub(crate) fn all_parked() -> bool {
    DOMAINS.lock().iter().all(|(_, p)| *p == Phase::Parked)
}

fn wake_all() {
    for (_, phase) in DOMAINS.lock().iter_mut() {
        *phase = Phase::Awake;
    }
}

/// Have every domain park. Those that decline are awake afterwards.
async fn park_all(limit_ms: u64) -> Result<(), DevicePmError> {
    for (_, phase) in DOMAINS.lock().iter_mut() {
        *phase = Phase::Requested;
    }
    let deadline = narf_time::Deadline::after_ms(limit_ms);
    while DOMAINS.lock().iter().any(|(_, p)| *p == Phase::Requested) {
        if deadline.expired() {
            wake_all();
            return Err(DevicePmError::Busy);
        }
        narf_time::sleep_ms(1).await;
    }
    Ok(())
}

/// The part of the sleep that needs the domains' tasks.
#[derive(Debug)]
pub(crate) struct CmSleep;

impl AsyncSystemPm for CmSleep {
    fn prepare_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(park_all(PARK_MS))
    }
    fn resume_from_suspend(&self) -> SystemPmFuture<'_> {
        Box::pin(async {
            wake_all();
            Ok(())
        })
    }
}

/// `tb_suspend_noirq` and `nhi_suspend_noirq`, then the whole sleep, then the
/// controller half of `nhi_resume_noirq`. The caller scans the fabric again and
/// then calls [`disable_wakes`]. A controller that does not stop keeps the
/// system awake: it is brought up again at once.
pub(crate) async fn park<R: Link>(
    ctl: &mut Control<R>,
    domain: &Domain,
    controller: &mut impl ResumeRecovery<R>,
) -> Result<(), Error> {
    suspend_routers(ctl, domain).await;
    let quiet = controller.quiet(ctl);
    answer(domain.id, if quiet { Phase::Parked } else { Phase::Awake });
    while phase(domain.id) == Phase::Parked {
        narf_time::sleep_ms(PARKED_POLL_MS).await;
    }
    controller.recover(ctl).await?;
    ctl.clear_failed();
    Ok(())
}

/// `tb_switch_suspend` for every router, the farthest ones first. As there, a
/// router that does not answer does not stop the sleep.
async fn suspend_routers(ctl: &mut impl Config, domain: &Domain) {
    let mut routers: Vec<&Router> = domain.routers.iter().collect();
    routers.sort_by_key(|r| core::cmp::Reverse(route_depth(r.route)));
    for router in routers {
        let _ = set_wake(ctl, router, true).await;
        let _ = set_sleep(ctl, router.route).await;
    }
}

/// `tb_switch_resume` for a configured router: no wakes while awake.
pub(crate) async fn disable_wakes(ctl: &mut impl Config, domain: &Domain) {
    for router in &domain.routers {
        let _ = set_wake(ctl, router, false).await;
    }
}

/// `usb4_switch_set_wake`. Routers may wake the system (`tb_switch_add`), for
/// the links in use and the USB 3 and PCIe devices behind them. A plug event may
/// not: Linux leaves that off until a user turns on the port's own wakeup.
async fn set_wake(ctl: &mut impl Config, router: &Router, enable: bool) -> Result<(), Error> {
    let route = router.route;
    for port in &router.ports {
        let upstream = port.number == router.upstream;
        if port.kind != 1 || port.usb4_cap == 0 || (route == 0 && upstream) {
            continue;
        }
        let at = port.usb4_cap + PORT_CS_19;
        let read = ctl.read(route, port.number, CfgSpace::Port, at, 1).await?[0];
        let mut value = read & !(PORT_CS_19_WOC | PORT_CS_19_WOD | PORT_CS_19_WOU4);
        if upstream || (enable && value & PORT_CS_19_PC != 0) {
            value |= PORT_CS_19_WOU4;
        }
        ctl.write(route, port.number, CfgSpace::Port, at, &[value])
            .await?;
    }
    if route != 0 {
        let read = ctl.read(route, 0, CfgSpace::Switch, ROUTER_CS_5, 1).await?[0];
        let mut value = read & !(ROUTER_CS_5_WOP | ROUTER_CS_5_WOU | ROUTER_CS_5_WOD);
        if enable {
            value |= ROUTER_CS_5_WOP | ROUTER_CS_5_WOU;
        }
        ctl.write(route, 0, CfgSpace::Switch, ROUTER_CS_5, &[value])
            .await?;
    }
    Ok(())
}

/// `usb4_switch_set_sleep`.
async fn set_sleep(ctl: &mut impl Config, route: u64) -> Result<(), Error> {
    let value = ctl.read(route, 0, CfgSpace::Switch, ROUTER_CS_5, 1).await?[0];
    ctl.write(
        route,
        0,
        CfgSpace::Switch,
        ROUTER_CS_5,
        &[value | ROUTER_CS_5_SLP],
    )
    .await?;
    wait_bit(ctl, route, ROUTER_CS_6, ROUTER_CS_6_SLPR, true).await?;
    Ok(())
}

#[cfg(feature = "kernel-test")]
#[path = "sleep_tests.rs"]
mod tests;
