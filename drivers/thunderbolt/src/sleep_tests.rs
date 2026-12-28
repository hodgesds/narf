// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The connection manager's sleep against models: no controller is touched.
use super::*;
use crate::ring::Packet;
use crate::topology::Port;
use crate::tunnel;
use alloc::collections::BTreeMap;
use core::future::Future;
use core::task::Poll;
use narf_kernel_test::{kernel_test_in, TestResult};

const DOMAIN: u32 = 0x5105;
const CAP: u16 = 8;

/// Run `body` with no real domain in the registry.
fn isolated(body: impl FnOnce() -> TestResult) -> TestResult {
    let real = core::mem::take(&mut *DOMAINS.lock());
    let result = body();
    *DOMAINS.lock() = real;
    result
}

/// Configuration words by route, port and offset, and the writes in order.
/// Every router is ready to sleep as soon as it is asked.
#[derive(Default)]
struct Fabric {
    words: BTreeMap<(u64, u8, u16), u32>,
    writes: Vec<(u64, u8, u16, u32)>,
}

impl Fabric {
    fn word(&self, route: u64, port: u8, offset: u16) -> u32 {
        let word = self.words.get(&(route, port, offset));
        word.copied().unwrap_or(0)
    }
}

impl Config for Fabric {
    async fn read(
        &mut self,
        route: u64,
        port: u8,
        _space: CfgSpace,
        offset: u16,
        _len: u8,
    ) -> Result<Vec<u32>, Error> {
        Ok(alloc::vec![self.word(route, port, offset)])
    }
    async fn write(
        &mut self,
        route: u64,
        port: u8,
        _space: CfgSpace,
        offset: u16,
        data: &[u32],
    ) -> Result<(), Error> {
        self.words.insert((route, port, offset), data[0]);
        self.writes.push((route, port, offset, data[0]));
        if port == 0 && offset == ROUTER_CS_5 && data[0] & ROUTER_CS_5_SLP != 0 {
            self.words.insert((route, 0, ROUTER_CS_6), ROUTER_CS_6_SLPR);
        }
        Ok(())
    }
}

fn router(route: u64, upstream: u8) -> Router {
    let lane = |number| Port {
        kind: 1,
        usb4_cap: CAP,
        ..Port::inactive(number)
    };
    Router {
        route,
        upstream,
        vendor: 0x1022,
        device: 1,
        version: 1,
        identity: None,
        nvm_version: None,
        ports: alloc::vec![lane(1), lane(2)],
    }
}

fn usb4_routers_sleep_farthest_first_and_wake_for_their_links() -> TestResult {
    const PORT: u16 = CAP + PORT_CS_19;
    const PTO: u32 = 1 << 24;
    let domain = Domain {
        id: DOMAIN,
        routers: alloc::vec![router(0, 7), router(1, 1)],
    };
    let mut fabric = Fabric::default();
    // Port 1 of the host leads to the device, which nothing is behind. A
    // wake on a plug event is left over.
    fabric
        .words
        .insert((0, 1, PORT), PORT_CS_19_PC | PORT_CS_19_WOC);
    fabric.words.insert((1, 2, PORT), PORT_CS_19_WOD);
    fabric
        .words
        .insert((1, 0, ROUTER_CS_5), PTO | ROUTER_CS_5_WOD);

    narf_scheduler::block_on_spin(suspend_routers(&mut fabric, &domain));
    let wakes = PTO | ROUTER_CS_5_WOP | ROUTER_CS_5_WOU;
    let expected: [(u64, u8, u16, u32); 7] = [
        (1, 1, PORT, PORT_CS_19_WOU4),
        (1, 2, PORT, 0),
        (1, 0, ROUTER_CS_5, wakes),
        (1, 0, ROUTER_CS_5, wakes | ROUTER_CS_5_SLP),
        (0, 1, PORT, PORT_CS_19_PC | PORT_CS_19_WOU4),
        (0, 2, PORT, 0),
        (0, 0, ROUTER_CS_5, ROUTER_CS_5_SLP),
    ];
    if fabric.writes != expected {
        return TestResult::Fail("routers slept differently from tb_switch_suspend");
    }

    fabric.words.insert((1, 0, ROUTER_CS_5), wakes);
    narf_scheduler::block_on_spin(disable_wakes(&mut fabric, &domain));
    if fabric.word(1, 0, ROUTER_CS_5) != PTO || fabric.word(0, 1, PORT) != PORT_CS_19_PC {
        return TestResult::Fail("the wakes stayed on after the resume");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/thunderbolt/sleep",
    usb4_routers_sleep_farthest_first_and_wake_for_their_links
);

/// A control channel that nothing may use: the domain has no routers.
#[derive(Debug)]
struct NoLink;

impl Link for NoLink {
    fn send(&mut self, _kind: u8, _words: &[u32]) -> Result<(), Error> {
        Err(Error::Failed)
    }
    fn receive(&mut self) -> Result<Option<Packet>, Error> {
        Err(Error::Failed)
    }
    async fn wait(&self, _millis: u64) {}
}

/// A controller that is running or stopped.
#[derive(Default)]
struct Hardware {
    stops: bool,
    running: bool,
    recovered: usize,
}

impl ResumeRecovery<NoLink> for Hardware {
    async fn recover(&mut self, _ctl: &mut Control<NoLink>) -> Result<(), Error> {
        self.running = true;
        self.recovered += 1;
        Ok(())
    }
    fn quiet(&mut self, _ctl: &mut Control<NoLink>) -> bool {
        self.running = !self.stops;
        self.stops
    }
}

/// Poll both futures to their end.
async fn both(a: impl Future<Output = ()>, b: impl Future<Output = ()>) {
    let mut a = core::pin::pin!(a);
    let mut b = core::pin::pin!(b);
    let (mut a_done, mut b_done) = (false, false);
    core::future::poll_fn(|cx| {
        a_done = a_done || a.as_mut().poll(cx).is_ready();
        b_done = b_done || b.as_mut().poll(cx).is_ready();
        if a_done && b_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// One sleep of a domain whose controller stops or does not. Returns whether
/// the domain was parked during the sleep, and the controller afterwards.
fn sleep_once(stops: bool) -> (bool, Hardware) {
    let _attached = Attached::new(DOMAIN);
    let domain = Domain {
        id: DOMAIN,
        routers: Vec::new(),
    };
    let mut hardware = Hardware {
        stops,
        running: true,
        recovered: 0,
    };
    let mut parked = false;
    let manager = async {
        let deadline = narf_time::Deadline::after_ms(1000);
        while !requested(DOMAIN) && !deadline.expired() {
            narf_time::sleep_ms(1).await;
        }
        let mut ctl = Control::new(NoLink);
        let _ = park(&mut ctl, &domain, &mut hardware).await;
    };
    let sleeper = async {
        let prepared = CmSleep.prepare_suspend().await.is_ok();
        parked = prepared && all_parked();
        let _ = CmSleep.resume_from_suspend().await;
    };
    narf_scheduler::block_on_spin(both(manager, sleeper));
    (parked, hardware)
}

fn usb4_manager_parks_for_the_sleep_and_comes_back() -> TestResult {
    isolated(|| {
        let (parked, hardware) = sleep_once(true);
        if !parked {
            return TestResult::Fail("the domain did not park for the sleep");
        }
        if !hardware.running || hardware.recovered != 1 {
            return TestResult::Fail("the controller was not brought up again once");
        }
        let (parked, hardware) = sleep_once(false);
        if parked {
            return TestResult::Fail("a controller that did not stop counts as parked");
        }
        if !hardware.running || hardware.recovered != 1 {
            return TestResult::Fail("a controller that did not stop was not recovered");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/thunderbolt/sleep",
    usb4_manager_parks_for_the_sleep_and_comes_back
);

/// The task of a domain with a tunnel, up to and after one sleep. It notes
/// where it got to.
async fn tunneled_task(log: Arc<IrqSafeSpinLock<Vec<&'static str>>>) {
    while !requested(DOMAIN) {
        narf_time::sleep_ms(1).await;
    }
    if !hold(DOMAIN).await {
        log.lock().push("called off");
        return;
    }
    log.lock().push("parks");
    let domain = Domain {
        id: DOMAIN,
        routers: Vec::new(),
    };
    let mut hardware = Hardware {
        stops: true,
        running: true,
        recovered: 0,
    };
    let _ = park(&mut Control::new(NoLink), &domain, &mut hardware).await;
    if hardware.recovered == 1 {
        log.lock().push("tunnels up");
    }
    restored(DOMAIN);
    core::future::pending::<()>().await;
}

/// `tb_suspend_noirq` and `tb_resume_noirq`: a domain with tunnels holds still
/// while the devices go to sleep, parks after them, and has its tunnels up
/// before they wake. No task runs meanwhile.
fn usb4_domain_with_tunnels_sleeps_after_its_devices() -> TestResult {
    isolated(|| {
        let log = Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let prepare = || {
            let attached = Attached::new(DOMAIN);
            let task = DOMAINS.lock()[0].task.clone();
            *task.future.lock() = Some(Box::pin(tunneled_task(log.clone())));
            let hold_still = core::future::poll_fn(|cx| {
                let _ = task.poll(cx);
                if holding(DOMAIN) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            });
            let mut prepared = false;
            let asks = async { prepared = park_all(1000).await.is_ok() };
            narf_scheduler::block_on_spin(both(asks, hold_still));
            (prepared, attached)
        };

        let (prepared, attached) = prepare();
        if !prepared || !all_still() || all_parked() || !log.lock().is_empty() {
            return TestResult::Fail("a domain with tunnels did not hold still for its devices");
        }
        if !park_late() || !all_parked() || log.lock().as_slice() != ["parks"] {
            return TestResult::Fail("a domain with tunnels did not park after its devices");
        }
        if !wake_late() || log.lock().as_slice() != ["parks", "tunnels up"] || wake_late() {
            return TestResult::Fail("the tunnels were not up before the devices woke");
        }
        drop(attached);

        // A device refused: the domain goes on without a sleep.
        log.lock().clear();
        let (prepared, _attached) = prepare();
        wake_all();
        if !prepared || !drive(1000, || !log.lock().is_empty()) || log.lock()[0] != "called off" {
            return TestResult::Fail("a domain that held still did not go on");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/thunderbolt/sleep",
    usb4_domain_with_tunnels_sleeps_after_its_devices
);

/// A task that does not answer costs a bounded wait, and the device phase
/// refuses the sleep while it runs.
fn usb4_awake_manager_refuses_the_sleep() -> TestResult {
    use narf_power::device_pm::{resume_all_devices, suspend_all_devices};

    isolated(|| {
        let _pm_registry = narf_power::device_pm::__test_isolate_registry();
        tunnel::__reset_orphaned_for_test();
        tunnel::__reset_pm_for_test();
        tunnel::forget_domain(u32::MAX);
        crate::pm::register();

        let attached = Attached::new(DOMAIN);
        if narf_scheduler::block_on_spin(park_all(5)) != Err(DevicePmError::Busy) {
            return TestResult::Fail("a domain that never parks did not end the wait");
        }
        if requested(DOMAIN) {
            return TestResult::Fail("the request outlived the refused sleep");
        }
        if suspend_all_devices().ok() {
            return TestResult::Fail("the controller lost its power under a running task");
        }
        drop(attached);
        if !suspend_all_devices().ok() || !resume_all_devices().ok() {
            return TestResult::Fail("a domain without a task refused the sleep");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "drivers/thunderbolt/sleep",
    usb4_awake_manager_refuses_the_sleep
);
