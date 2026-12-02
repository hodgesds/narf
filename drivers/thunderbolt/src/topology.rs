//! Live USB4 router enumeration. Bounded capability chains and topology depth;
//! router identities are scoped by NHI domain, never by a global last device.
use super::{
    cm::{compose_downstream, route_depth, CfgSpace},
    control::{Config, Control},
    retimer::{self, Retimer},
    ring::Error,
};
use alloc::vec::Vec;
use core::fmt::Write as _;
use narf_lib::sync::IrqSafeSpinLock;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub number: u8,
    pub kind: u32,
    pub adapter_cap: u16,
    pub phy_cap: u16,
    pub usb4_cap: u16,
    pub max_in_hop: u16,
    pub max_out_hop: u16,
    pub total_credits: u16,
    pub secondary: bool,
    /// Retimers enumerated on this port's link (lane adapters
    /// only), in index order from this router. Empty when the link
    /// carries no retimers — or when enumeration faulted, in which
    /// case `retimer_fault` says why.
    pub retimers: Vec<Retimer>,
    /// The typed fault from the last retimer enumeration of this
    /// port's link (a bonding disagreement, a refused or garbage
    /// sideband reply, a timeout), or None when enumeration
    /// completed — including the no-retimer case.
    pub retimer_fault: Option<retimer::Error>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Router {
    pub route: u64,
    pub upstream: u8,
    pub vendor: u16,
    pub device: u16,
    pub ports: Vec<Port>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub id: u32,
    pub routers: Vec<Router>,
}
static DOMAINS: IrqSafeSpinLock<Vec<Domain>> = IrqSafeSpinLock::new(Vec::new());
pub fn domains() -> Vec<Domain> {
    DOMAINS.lock().clone()
}

/// ROUTER_CS_4 plug-events delay (bits 7:0, in ms) a USB4 router is
/// configured with. Linux `tb_switch_configure` (switch.c:2635):
/// `sw->config.plug_events_delay = 0xa`.
pub(crate) const ROUTER_CS_4_PLUG_EVENTS_DELAY: u32 = 0x0a;
/// ROUTER_CS_4 CMUV (bits 15:8) for USB4 v1 / v2 routers. Linux
/// `tb_regs.h:201-202`, chosen by `usb4_switch_version(sw) < 2` in
/// `tb_switch_configure` (switch.c:2631-2634).
pub(crate) const ROUTER_CS_4_CMUV_V1: u32 = 0x10;
pub(crate) const ROUTER_CS_4_CMUV_V2: u32 = 0x20;

pub(crate) async fn wait_bit(
    ctl: &mut impl Config,
    route: u64,
    offset: u16,
    bit: u32,
    set: bool,
) -> Result<u32, Error> {
    let deadline = narf_time::Deadline::after_ms(500);
    loop {
        let value = ctl.read(route, 0, CfgSpace::Switch, offset, 1).await?[0];
        if (value & bit != 0) == set {
            return Ok(value);
        }
        if deadline.expired() {
            return Err(Error::Timeout);
        }
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(10).as_instant()).await;
    }
}
pub(crate) async fn router_operation(
    ctl: &mut impl Config,
    route: u64,
    opcode: u16,
    metadata: u32,
) -> Result<(u8, u32), Error> {
    ctl.write(route, 0, CfgSpace::Switch, 25, &[metadata])
        .await?;
    ctl.write(route, 0, CfgSpace::Switch, 26, &[opcode as u32 | (1 << 31)])
        .await?;
    let value = wait_bit(ctl, route, 26, 1 << 31, false).await?;
    if value & (1 << 30) != 0 {
        return Err(Error::Remote(0xff));
    }
    let metadata = ctl.read(route, 0, CfgSpace::Switch, 25, 1).await?[0];
    Ok((((value >> 24) & 63) as u8, metadata))
}
async fn port(ctl: &mut impl Config, route: u64, number: u8) -> Result<Port, Error> {
    let hdr = ctl.read(route, number, CfgSpace::Port, 0, 8).await?;
    let mut p = Port {
        number,
        kind: hdr[2] & 0xffffff,
        adapter_cap: 0,
        phy_cap: 0,
        usb4_cap: 0,
        max_in_hop: (hdr[5] & 2047) as u16,
        max_out_hop: ((hdr[5] >> 11) & 2047) as u16,
        total_credits: ((hdr[4] >> 20) & 1023) as u16,
        secondary: false,
        retimers: Vec::new(),
        retimer_fault: None,
    };
    let mut next = (hdr[1] & 255) as u16;
    let mut seen = [false; 256];
    while next != 0 {
        if !(8..256).contains(&next) || seen[next as usize] {
            return Err(Error::Invalid);
        }
        seen[next as usize] = true;
        let cap = ctl.read(route, number, CfgSpace::Port, next, 1).await?[0];
        match (cap >> 8) & 255 {
            1 => p.phy_cap = next,
            4 => p.adapter_cap = next,
            6 => p.usb4_cap = next,
            _ => {}
        }
        next = (cap & 255) as u16;
    }
    Ok(p)
}
async fn router(
    ctl: &mut impl Config,
    route: u64,
    upstream: u8,
    controls: u32,
    configure: bool,
    parent_pcie_down: bool,
) -> Result<Router, Error> {
    let mut h = ctl.read(route, 0, CfgSpace::Switch, 0, 5).await?;
    let version = h[4] >> 29;
    if version == 0 {
        return Err(Error::Invalid);
    } // legacy ICM routers need their own CM.
    let count = ((h[1] >> 14) & 63) as u8;
    let upstream = if route == 0 {
        0
    } else if upstream != 0 {
        upstream
    } else {
        ((h[1] >> 8) & 63) as u8
    };
    if count == 0 || upstream > count {
        return Err(Error::Invalid);
    }
    let configure = configure
        || h[3] & (1 << 31) == 0
        || h[2] != route as u32
        || h[3] & 0x3f_ffff != (route >> 32) as u32;
    if configure {
        h[1] = (h[1] & !((7 << 20) | (63 << 8)))
            | (route_depth(route) << 20)
            | ((upstream as u32) << 8);
        h[2] = route as u32;
        h[3] = (route >> 32) as u32 | (1 << 31);
        // ROUTER_CS_4: plug-events delay and CM USB4 version, as Linux
        // `tb_switch_configure` (switch.c:2632-2635).
        let cmuv = if version < 2 {
            ROUTER_CS_4_CMUV_V1
        } else {
            ROUTER_CS_4_CMUV_V2
        };
        h[4] = (h[4] & !0xffff) | ROUTER_CS_4_PLUG_EVENTS_DELAY | (cmuv << 8);
        ctl.write(route, 0, CfgSpace::Switch, 1, &h[1..5]).await?;
        if route != 0 {
            let mut config = ctl.read(route, 0, CfgSpace::Switch, 5, 1).await?[0];
            config &= !((1 << 24) | (1 << 25) | (1 << 26));
            config |= 1 << 23; // This CM only implements USB4, not TBT3.
            if controls & 1 != 0 {
                config |= 1 << 25;
            }
            // ROUTER_CS_5 PTO (bit 24): PCIe tunnelling on this
            // router is enabled only when firmware granted PCIe
            // control in `_OSC` AND the parent router carries a
            // PCIe downstream adapter a tunnel could originate
            // from — the same two conditions the USB4 router-setup
            // sequence specifies. Without the grant the bit stays
            // clear and no PCIe path is ever programmed.
            if controls & super::firmware::CONTROL_PCIE != 0 && parent_pcie_down {
                config |= 1 << 24;
            }
            ctl.write(route, 0, CfgSpace::Switch, 5, &[config]).await?;
            wait_bit(ctl, route, 6, 1 << 24, true).await?;
            ctl.write(route, 0, CfgSpace::Switch, 5, &[config | (1 << 31)])
                .await?;
            wait_bit(ctl, route, 6, 1 << 25, true).await?;
        }
    }
    let mut ports: Vec<Port> = Vec::new();
    for number in 1..=count {
        let mut p = port(ctl, route, number).await?;
        // USB4 default lane pairing matches tb_switch_default_link_ports.
        if p.kind == 1
            && ports
                .last()
                .is_some_and(|last| last.kind == 1 && !last.secondary)
        {
            p.secondary = true;
        }
        if configure && matches!(p.kind, 1 | 0x0e0101 | 0x0e0102) {
            let value = ctl.read(route, number, CfgSpace::Port, 5, 1).await?[0];
            ctl.write(route, number, CfgSpace::Port, 5, &[value & !(1 << 31)])
                .await?;
        }
        if p.kind == 1 && p.number != upstream && !p.secondary {
            // Downstream router config space remains inaccessible until LCK clears.
            let value = ctl.read(route, number, CfgSpace::Port, 4, 1).await?[0];
            if value & (1 << 31) != 0 {
                ctl.write(route, number, CfgSpace::Port, 4, &[value & !(1 << 31)])
                    .await?;
            }
        }
        ports.push(p);
    }
    Ok(Router {
        route,
        upstream,
        vendor: h[0] as u16,
        device: (h[0] >> 16) as u16,
        ports,
    })
}
pub(crate) async fn scan(
    ctl: &mut impl Config,
    id: u32,
    controls: u32,
    previous: &Domain,
) -> Result<Domain, Error> {
    let mut result = Domain {
        id,
        routers: Vec::new(),
    };
    // Queue entries carry whether the parent router carries a PCIe
    // downstream adapter, which the child router's tunnelling
    // configuration (ROUTER_CS_5 PTO) is conditioned on.
    let mut queue = alloc::vec![(0, 0, false)];
    let mut index = 0;
    while index < queue.len() {
        let (route, upstream, parent_pcie_down) = queue[index];
        index += 1;
        let known = previous.routers.iter().any(|r| r.route == route);
        let mut router =
            match router(ctl, route, upstream, controls, !known, parent_pcie_down).await {
                Ok(r) => r,
                Err(Error::Remote(0 | 1 | 4)) if route != 0 => continue,
                Err(e) => return Err(e),
            };
        if route_depth(route) < 5 {
            for p in &router.ports {
                if p.kind != 1 || p.number == router.upstream || p.secondary || p.phy_cap == 0 {
                    continue;
                }
                let state = ctl
                    .read(route, p.number, CfgSpace::Port, p.phy_cap + 1, 1)
                    .await?[0];
                if matches!((state >> 26) & 15, 2..=6) && queue.len() < 64 {
                    let child = compose_downstream(route, route_depth(route), p.number)
                        .ok_or(Error::Invalid)?;
                    let pcie_down = router.ports.iter().any(|p| p.kind == 0x100101);
                    queue.push((child, 0, pcie_down));
                }
            }
        }
        // Retimer enumeration rides the same link-up evidence as
        // child discovery: a lane-0 port whose PHY reports a
        // trained link state. Enumeration is best-effort discovery
        // — a fault is recorded on the port as a typed value (and
        // published with the domain snapshot) rather than failing
        // the scan, but it is never silently folded into the
        // no-retimer state.
        for p in router.ports.iter_mut() {
            if p.kind != 1
                || p.number == router.upstream
                || p.secondary
                || p.phy_cap == 0
                || p.usb4_cap == 0
            {
                continue;
            }
            let state = match ctl
                .read(route, p.number, CfgSpace::Port, p.phy_cap + 1, 1)
                .await
            {
                Ok(value) => value[0],
                Err(_) => continue,
            };
            if !matches!((state >> 26) & 15, 2..=6) {
                continue;
            }
            match retimer::scan_link(ctl, route, p).await {
                Ok(chain) => {
                    p.retimers = chain;
                    p.retimer_fault = None;
                }
                Err(fault) => {
                    p.retimers = Vec::new();
                    p.retimer_fault = Some(fault);
                }
            }
        }
        result.routers.push(router);
    }
    Ok(result)
}
pub(crate) async fn run(id: u32, controls: u32, ctl: &mut Control) -> Result<(), Error> {
    let mut current = Domain {
        id,
        routers: Vec::new(),
    };
    let mut tunnels = Vec::new();
    let mut xd = super::xdomain::Engine::new(id, controls);
    let mut xd_identified = false;
    let result = async {
        loop {
            // Tunnel suspend/replay service (#1035): the device-PM
            // handler latches requests in `tunnel`'s PM state; the
            // quiesce/replay itself runs here, in task context,
            // where config transactions may await.
            if super::tunnel::pm_phase(id) == super::tunnel::PmPhase::SuspendRequested {
                if let Err(e) = super::tunnel::service_pm_suspend(ctl, &current, &mut tunnels).await
                {
                    let _ = writeln!(
                        narf_console::Writer,
                        "usb4: domain {id}: tunnel quiesce failed: {e:?}; suspend stays refused"
                    );
                }
            }
            if super::tunnel::pm_phase(id) == super::tunnel::PmPhase::ResumeRequested {
                // Replay against the re-scanned topology, never
                // the pre-sleep snapshot.
                let next = scan(ctl, id, controls, &current).await?;
                let changed = next != current;
                current = next;
                if changed {
                    let mut domains = DOMAINS.lock();
                    domains.retain(|d| d.id != id);
                    domains.push(current.clone());
                }
                super::tunnel::service_pm_resume(ctl, &current, &mut tunnels).await?;
            }
            if matches!(
                super::tunnel::pm_phase(id),
                super::tunnel::PmPhase::Quiesced | super::tunnel::PmPhase::SuspendRequested
            ) {
                // The fabric is quiesced (or draining): no scan or
                // reconcile — rediscovery must not reprogram the
                // paths suspend drained. Just poll for the resume
                // latch and for events on the usual cadence.
                let deadline = narf_time::Deadline::after_ms(1000);
                loop {
                    ctl.poll_events()?;
                    if !ctl.events.is_empty() || deadline.expired() {
                        break;
                    }
                    ctl.ring.wait(20).await;
                }
                continue;
            }
            // Process detach before discovery: a replacement at the same route
            // must not inherit the previous peripheral's paths or configuration.
            for event in core::mem::take(&mut ctl.events)
                .into_iter()
                .filter(|e| e.unplug)
            {
                let subtree = current
                    .routers
                    .iter()
                    .find(|r| r.route == event.route)
                    .and_then(|r| r.ports.iter().find(|p| p.number == event.port))
                    .filter(|p| p.kind == 1)
                    .and_then(|_| {
                        compose_downstream(event.route, route_depth(event.route), event.port)
                    });
                if let Some(root) = subtree {
                    current.routers.retain(|r| !in_subtree(r.route, root));
                }
                let mut index = 0;
                while index < tunnels.len() {
                    let t: &super::tunnel::Tunnel = &tunnels[index];
                    let ends = [t.display.input, t.display.output];
                    if ends.iter().any(|e| {
                        (e.route == event.route && e.port == event.port)
                            || subtree.is_some_and(|root| in_subtree(e.route, root))
                    }) {
                        tunnels[index].teardown(ctl, &current).await?;
                        tunnels.remove(index);
                    } else {
                        index += 1;
                    }
                }
            }
            let next = scan(ctl, id, controls, &current).await?;
            let changed = next != current;
            current = next;
            super::tunnel::reconcile(ctl, &current, &mut tunnels, controls).await?;
            // XDomain rides the same pass: the engine derives this
            // host's identity from the first scan's host router,
            // then probes depth-1 routers for a peer host and drives
            // discovery, property fetch and ThunderboltIP sessions.
            // It absorbs peer-level errors itself, so a dead or
            // hostile peer cannot fail the CM loop.
            if !xd_identified {
                if let Some((uuid, root)) = super::xdomain::local_identity(&current) {
                    xd.set_identity(uuid, root);
                    xd_identified = true;
                }
            }
            xd.service(ctl, &current).await;
            if changed {
                let _ = writeln!(
                    narf_console::Writer,
                    "usb4: domain {id}: {} routers",
                    current.routers.len()
                );
                for router in &current.routers {
                    for p in &router.ports {
                        if let Some(fault) = p.retimer_fault {
                            let _ = writeln!(
                                narf_console::Writer,
                                "usb4: domain {id}: route {:#x} port {} retimer fault: {:?}",
                                router.route,
                                p.number,
                                fault
                            );
                        } else if !p.retimers.is_empty() {
                            let _ = writeln!(
                                narf_console::Writer,
                                "usb4: domain {id}: route {:#x} port {}: {} retimers",
                                router.route,
                                p.number,
                                p.retimers.len()
                            );
                        }
                    }
                }
                let mut domains = DOMAINS.lock();
                domains.retain(|d| d.id != id);
                domains.push(current.clone());
            }
            let deadline = narf_time::Deadline::after_ms(1000);
            loop {
                ctl.poll_events()?;
                if !ctl.events.is_empty() || deadline.expired() {
                    break;
                }
                ctl.ring.wait(20).await;
            }
        }
    }
    .await;
    for tunnel in tunnels.iter_mut().rev() {
        let _ = tunnel.teardown(ctl, &current).await;
    }
    // Disconnect the XDomain data paths too: their Hops entries
    // are not tunnel-journaled, and leaving them enabled would
    // route frames at NHI rings that stop with the engine's
    // peers when `xd` drops at the end of this scope. The device
    //-PM teardown after run() returns revokes bus mastering
    // before any ring state is freed.
    ctl.release_all_data_links().await;
    // A teardown that could not roll its journal back (e.g. a
    // poisoned channel) leaves paths possibly programmed in the
    // routers with no owner; record that so the device-PM handler
    // keeps refusing suspend for this domain. A clean exit clears
    // any earlier mark.
    super::tunnel::note_orphaned_paths(id, tunnels.iter().any(|t| t.has_unrolled_writes()));
    DOMAINS.lock().retain(|d| d.id != id);
    super::tunnel::forget_domain(id);
    super::xdomain::forget_domain(id);
    result
}

fn in_subtree(route: u64, root: u64) -> bool {
    let depth = route_depth(root);
    if depth == 0 {
        return true;
    }
    route & ((1u64 << (depth * 8)) - 1) == root
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::super::tunnel::tests::Model;
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};
    fn usb4_live_enumeration_unlocks_and_bounds_capabilities() -> TestResult {
        let mut m = Model::default();
        for (route, count, upstream) in [(0u64, 2u32, 0u32), (1, 3, 1)] {
            m.put(route, 0, CfgSpace::Switch, 0, 0x1234_1022);
            m.put(
                route,
                0,
                CfgSpace::Switch,
                1,
                (count << 14) | (upstream << 8),
            );
            m.put(route, 0, CfgSpace::Switch, 4, 1 << 29);
            m.put(route, 0, CfgSpace::Switch, 6, (1 << 24) | (1 << 25));
            for number in 1..=count as u8 {
                m.put(route, number, CfgSpace::Port, 1, 8);
                m.put(
                    route,
                    number,
                    CfgSpace::Port,
                    2,
                    if number == 3 { 0x0e0102 } else { 1 },
                );
                m.put(route, number, CfgSpace::Port, 4, (64 << 20) | (1 << 31));
                m.put(
                    route,
                    number,
                    CfgSpace::Port,
                    5,
                    15 | (15 << 11) | (1 << 31),
                );
                m.put(
                    route,
                    number,
                    CfgSpace::Port,
                    8,
                    if number == 3 { 4 << 8 } else { 1 << 8 },
                );
                m.put(route, number, CfgSpace::Port, 9, 2 << 26);
            }
        }
        let previous = Domain {
            id: 99,
            routers: Vec::new(),
        };
        let found = match narf_scheduler::block_on_spin(scan(&mut m, 99, 3, &previous)) {
            Ok(d) => d,
            Err(_) => return TestResult::Fail("native two-router enumeration"),
        };
        if found.routers.len() != 2
            || found.routers[1].upstream != 1
            || !found.routers[0].ports[1].secondary
            || m.get(0, 1, CfgSpace::Port, 4) & (1 << 31) != 0
            || m.get(1, 3, CfgSpace::Port, 5) & (1 << 31) != 0
            || m.get(1, 0, CfgSpace::Switch, 5) & (1 << 24) != 0
        {
            return TestResult::Fail("lane pairing, unlock, hotplug or PCIe ownership");
        }
        m.put(0, 1, CfgSpace::Port, 8, (1 << 8) | 8);
        if narf_scheduler::block_on_spin(port(&mut m, 0, 1)) != Err(Error::Invalid)
            || !in_subtree(0x0301, 1)
            || in_subtree(0x0302, 1)
        {
            return TestResult::Fail("capability cycle/subtree validation");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_live_enumeration_unlocks_and_bounds_capabilities
    );

    fn usb4_router_config_pcie_bit_follows_grant() -> TestResult {
        // The host router carries a PCIe downstream adapter; the
        // child router's ROUTER_CS_5 PTO bit (24) must be set
        // exactly when the _OSC grant includes PCIe control
        // (controls bit 2), with configuration-valid (bit 31) set
        // in both cases.
        for (controls, pto) in [(7u32, true), (3, false)] {
            let mut m = Model::default();
            for (route, count, upstream) in [(0u64, 2u32, 0u32), (1, 2, 1)] {
                m.put(route, 0, CfgSpace::Switch, 0, 0x1234_1022);
                m.put(
                    route,
                    0,
                    CfgSpace::Switch,
                    1,
                    (count << 14) | (upstream << 8),
                );
                m.put(route, 0, CfgSpace::Switch, 4, 1 << 29);
                m.put(route, 0, CfgSpace::Switch, 6, (1 << 24) | (1 << 25));
                for number in 1..=count as u8 {
                    let kind = if number == 2 {
                        if route == 0 {
                            0x100101
                        } else {
                            0x100102
                        }
                    } else {
                        1
                    };
                    m.put(route, number, CfgSpace::Port, 1, 8);
                    m.put(route, number, CfgSpace::Port, 2, kind);
                    m.put(route, number, CfgSpace::Port, 4, (64 << 20) | (1 << 31));
                    m.put(
                        route,
                        number,
                        CfgSpace::Port,
                        5,
                        15 | (15 << 11) | (1 << 31),
                    );
                    m.put(route, number, CfgSpace::Port, 8, 1 << 8);
                    m.put(route, number, CfgSpace::Port, 9, 2 << 26);
                }
            }
            let previous = Domain {
                id: 99,
                routers: Vec::new(),
            };
            let scanned = narf_scheduler::block_on_spin(scan(&mut m, 99, controls, &previous));
            let found = match scanned {
                Ok(d) => d,
                Err(_) => return TestResult::Fail("PCIe-bit scan failed"),
            };
            let cs5 = m.get(1, 0, CfgSpace::Switch, 5);
            if found.routers.len() != 2 || (cs5 & (1 << 24) != 0) != pto || cs5 & (1 << 31) == 0 {
                return TestResult::Fail("ROUTER_CS_5 PTO does not follow the _OSC PCIe grant");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_router_config_pcie_bit_follows_grant
    );

    /// Router configuration writes ROUTER_CS_4 the way Linux
    /// `tb_switch_configure` does (switch.c:2631-2635): plug-events
    /// delay 0x0a and CMUV 0x10 for a USB4 v1 router, 0x20 for v2
    /// (tb_regs.h:201-202), keeping bits 31:16. Negative: the 255 ms
    /// delay a router may carry is not kept, and a v2 router is not
    /// given the v1 CMUV.
    fn usb4_router_cs4_plug_delay_and_cmuv_follow_linux() -> TestResult {
        if ROUTER_CS_4_PLUG_EVENTS_DELAY != 0x0a
            || ROUTER_CS_4_CMUV_V1 != 0x10
            || ROUTER_CS_4_CMUV_V2 != 0x20
        {
            return TestResult::Fail("ROUTER_CS_4 constants differ from Linux");
        }
        for (major, cmuv) in [(1u32, 0x10u32), (2, 0x20)] {
            let mut m = Model::default();
            m.put(0, 0, CfgSpace::Switch, 0, 0x1234_1022);
            m.put(0, 0, CfgSpace::Switch, 1, 1 << 14);
            // Thunderbolt version byte (USB4 major in bits 31:29), a
            // stale 255 ms delay and an unrelated byte to preserve.
            m.put(
                0,
                0,
                CfgSpace::Switch,
                4,
                (major << 29) | (0x5a << 16) | 0xff,
            );
            m.put(0, 1, CfgSpace::Port, 1, 0);
            m.put(0, 1, CfgSpace::Port, 2, 0x100101);
            let previous = Domain {
                id: 7,
                routers: Vec::new(),
            };
            if narf_scheduler::block_on_spin(scan(&mut m, 7, 0, &previous)).is_err() {
                return TestResult::Fail("host-router scan failed");
            }
            let cs4 = m.get(0, 0, CfgSpace::Switch, 4);
            if cs4 != (major << 29) | (0x5a << 16) | (cmuv << 8) | 0x0a {
                return TestResult::Fail("ROUTER_CS_4 not written as Linux tb_switch_configure");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/thunderbolt/topology",
        usb4_router_cs4_plug_delay_and_cmuv_follow_linux
    );
}
