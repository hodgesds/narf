// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/broadcom/brcm80211/. See LICENSES.md.

//! Common final publication fences through actual CYW SDPCM/BDC progress.
use super::*;

fn downlink() -> Vec<u8> {
    let p = network_plan();
    udp_ipv4(
        OWN,
        AP,
        p.server_ip,
        p.lease_ip,
        12345,
        54321,
        b"cyw-native-final-boundary",
    )
}
fn no_vht() -> Result<(), &'static str> {
    for secured in [false, true] {
        let h = Harness::new_features(secured, None, None, Some((1, 0)))?;
        h.scan_and_associate(secured)?;
        let state = h.device.state.try_lock().unwrap();
        if state.station.vht_capabilities() != [None, None]
            || state.station.vht_connection()
            || h.device.get_wireless_info().hw_caps.vht_supported
            || h.device
                .phy_capabilities(2400)
                .is_none_or(|c| c.vht.is_some())
            || h.device.phy_capabilities(5000).is_some()
            || h.bus
                .firmware
                .lock()
                .mfp_commands()
                .iter()
                .any(|(_, b)| b.starts_with(b"vhtmode\0") || b.starts_with(b"txstreams\0"))
        {
            return Err("CYW43439 inherited another FullMAC family's VHT probe or capability");
        }
    }
    Ok(())
}
fn smoke_cyw_native_ht20_never_promotes_bcm_vht_capabilities() -> TestResult {
    no_vht().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_ht20_never_promotes_bcm_vht_capabilities
);

fn final_boundary() -> Result<(), &'static str> {
    for point in [
        ReceivePoint::AfterFrameAllocation,
        ReceivePoint::BeforeCallback,
    ] {
        let h = Harness::new_features(true, None, None, Some((1, 0)))?;
        h.scan_and_associate(true)?;
        let packet = downlink();
        h.bus.downlink(&packet);
        h.bus.downlink(&packet);
        let captured = h.device.step();
        if captured.len() != 2 {
            return Err("native SDPCM pair missing at final boundary");
        }
        let hit = Arc::new(AtomicBool::new(false));
        let once = hit.clone();
        let bus = h.bus.clone();
        *h.device.receive_hook.lock() = Some(Arc::new(move |at| {
            if at == point && !once.swap(true, Ordering::AcqRel) {
                bus.lose_link();
            }
        }));
        if h.device.deliver_received(captured)
            || !hit.load(Ordering::Acquire)
            || h.device.link_up()
            || h.received(&packet)
        {
            return Err("current native link event missed final IPC/callback fence");
        }
        *h.device.receive_hook.lock() = None;
    }
    let h = Harness::new_features(true, None, None, Some((1, 0)))?;
    h.scan_and_associate(true)?;
    let packet = downlink();
    h.bus.downlink(&packet);
    let captured = h.device.step();
    ready(h.device.disassociate())?.map_err(|_| "native SDPCM teardown")?;
    h.scan_and_associate(true)?;
    if h.device.deliver_received(captured) || h.received(&packet) {
        return Err("same-peer native CYW rejoin authorized an old receive batch");
    }
    h.bus.downlink(&packet);
    for _ in 0..4 {
        h.device.drain();
    }
    if !h.received(&packet) {
        return Err("current CYW receive epoch lost its positive native control");
    }
    Ok(())
}
fn smoke_cyw_native_final_link_receipts_and_same_peer_receive_epoch() -> TestResult {
    final_boundary().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_final_link_receipts_and_same_peer_receive_epoch
);

fn step_drains_napi_poll_weight_frames() -> Result<(), &'static str> {
    let h = Harness::new_features(true, None, None, Some((1, 0)))?;
    h.scan_and_associate(true)?;
    let packet = downlink();
    // One budget (64) plus a remainder, mirroring the mt76 poll-weight test.
    for _ in 0..(ModelDevice::RX_STEP_BUDGET + 6) {
        h.bus.downlink(&packet);
    }
    // One `step` pulls at most `RECEIVE_BUDGET` (16) new frames from the
    // transport per poll, so pre-fill the runtime queue with four polls
    // before measuring the step drain itself.
    {
        let mut state = h
            .device
            .state
            .try_lock()
            .ok_or("native CYW step-drain state lock")?;
        for _ in 0..4 {
            state
                .station
                .poll()
                .map_err(|_| "native CYW step-drain pre-fill poll failed")?;
        }
    }
    let first = h.device.step();
    if first.len() != ModelDevice::RX_STEP_BUDGET {
        return Err("native CYW step did not drain NAPI poll weight frames");
    }
    let second = h.device.step();
    if second.len() != 6 {
        return Err("native CYW step did not drain the remaining frames");
    }
    let third = h.device.step();
    if !third.is_empty() {
        return Err("native CYW step drained frames after the queue emptied");
    }
    Ok(())
}
fn tagged(tag: u16) -> Vec<u8> {
    let mut frame = OWN.to_vec();
    frame.extend_from_slice(&AP);
    frame.extend_from_slice(&[0x88, 0xb5]);
    frame.extend_from_slice(&tag.to_be_bytes());
    frame.resize(60, 0);
    frame
}
/// Delivering a frame polls the bus too. With more traffic waiting there than
/// the queue holds, those polls must not read ahead of it.
fn steady_traffic() -> Result<(), &'static str> {
    let h = Harness::new_features(true, None, None, Some((1, 0)))?;
    h.scan_and_associate(true)?;
    let mut expected = Vec::new();
    for tag in 0..300u16 {
        let frame = tagged(tag);
        h.bus.downlink(&frame);
        expected.push(frame);
    }
    let mut seen = Vec::new();
    for _ in 0..24 {
        let captured = h.device.step();
        seen.extend(captured.iter().map(|received| received.bytes.clone()));
        let _ = h.device.deliver_received(captured);
    }
    if seen != expected || !h.device.link_up() {
        return Err("delivery read past the CYW packet queue and lost frames");
    }
    Ok(())
}
fn smoke_cyw_native_steady_traffic_stays_on_the_bus() -> TestResult {
    steady_traffic().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_steady_traffic_stays_on_the_bus
);
/// Frames of a secondary interface wait on the bus as well. Interface 0 goes on
/// even if nobody takes them.
fn secondary_traffic() -> Result<(), &'static str> {
    for taken in [true, false] {
        let h = Harness::new_features(true, None, None, Some((1, 0)))?;
        h.scan_and_associate(true)?;
        let state = || h.device.state.try_lock().ok_or("native CYW state lock");
        state()?
            .station
            .runtime
            .vif_open(1)
            .map_err(|_| "secondary ifidx not opened")?;
        let expected: Vec<_> = (0..60).map(tagged).collect();
        for frame in &expected {
            h.bus.downlink(frame);
            h.bus.downlink_on(1, frame);
        }
        let mut primary = Vec::new();
        let mut secondary = Vec::new();
        for _ in 0..24 {
            let captured = h.device.step();
            primary.extend(captured.iter().map(|received| received.bytes.clone()));
            let _ = h.device.deliver_received(captured);
            if taken {
                let mut state = state()?;
                secondary.extend(core::iter::from_fn(|| {
                    state.station.runtime.pop_vif_data(1)
                }));
            }
        }
        if primary != expected || !h.device.link_up() {
            return Err("secondary traffic stalled interface 0 or lost its frames");
        }
        if taken && secondary != expected {
            return Err("delivery read past the secondary queue and lost frames");
        }
    }
    Ok(())
}
fn smoke_cyw_native_secondary_traffic_stays_on_the_bus() -> TestResult {
    secondary_traffic().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_secondary_traffic_stays_on_the_bus
);
/// The worker goes on at once while a step leaves frames behind, because no new
/// interrupt announces them. An idle bus lets it sleep.
fn worker_backlog() -> Result<(), &'static str> {
    let h = Harness::new_features(true, None, None, Some((1, 0)))?;
    h.scan_and_associate(true)?;
    for tag in 0..200 {
        h.bus.downlink(&tagged(tag));
    }
    {
        let mut worker = pin!(h.device.clone().receive_worker());
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..12 {
            if worker.as_mut().poll(&mut context).is_ready() {
                return Err("the receive worker ended");
            }
        }
    }
    let mut received = 0;
    {
        let mut slot = h.device.rx.lock();
        let ring = slot.as_mut().ok_or("receive ring")?;
        while let Ok(Some(_)) = ring.try_recv() {
            received += 1;
        }
    }
    if received != 200 {
        return Err("the receive worker slept with frames left behind");
    }
    if h.device.receive_pass() != Some(false)
        || h.device.lifecycle.receive_left.load(Ordering::Acquire)
    {
        return Err("an idle bus kept the receive worker running");
    }
    Ok(())
}
fn smoke_cyw_native_worker_works_off_a_backlog_without_sleeping() -> TestResult {
    worker_backlog().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_worker_works_off_a_backlog_without_sleeping
);
/// `brcmf_netdev_start_xmit` gives a frame to the bus at once. Here a sender
/// wakes the sleeping worker, which sends all that is queued before it sleeps.
fn transmit_wakes_the_worker() -> Result<(), &'static str> {
    let h = Harness::new_features(true, None, None, Some((1, 0)))?;
    h.scan_and_associate(true)?;
    let mut worker = pin!(h.device.clone().receive_worker());
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0..8 {
        if worker.as_mut().poll(&mut context).is_ready() {
            return Err("the worker ended");
        }
    }
    let plan = network_plan();
    let frame = udp_ipv4(
        AP,
        OWN,
        plan.lease_ip,
        plan.server_ip,
        49153,
        7,
        b"cyw-transmit-wake",
    );
    let before = h.device.lifecycle.service.lock().count();
    for _ in 0..3 {
        h.device.enqueue(&frame).map_err(|()| "uplink enqueue")?;
    }
    if h.device.lifecycle.service.lock().count() == before {
        return Err("a sender did not wake the worker");
    }
    for _ in 0..16 {
        if worker.as_mut().poll(&mut context).is_ready() {
            return Err("the worker ended with frames to send");
        }
    }
    let mut state = h.device.state.try_lock().ok_or("station in use")?;
    if state.pending.is_some() || matches!(state.tx.try_recv(), Ok(Some(_))) {
        return Err("the worker slept with frames left to send");
    }
    Ok(())
}
fn smoke_cyw_native_transmit_wakes_the_worker() -> TestResult {
    transmit_wakes_the_worker().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_transmit_wakes_the_worker
);
static DELIVERED: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
/// A receive handler that drains again, as a socket wait on another CPU can
/// while the worker still delivers its batch.
fn second_caller(_: &str, frame: &mut [u8]) {
    if frame.get(12..14) == Some(&[0x88, 0xb5][..]) {
        DELIVERED.lock().push(frame.to_vec());
        drain();
    }
}
/// A second caller does not deliver a later batch into the middle of this one.
fn two_callers() -> Result<(), &'static str> {
    let h = Harness::new_features(true, None, None, Some((1, 0)))?;
    h.scan_and_associate(true)?;
    let expected: Vec<_> = (0..200).map(tagged).collect();
    for frame in &expected {
        h.bus.downlink(frame);
    }
    DELIVERED.lock().clear();
    narf_net::iface::install_rx_handler(second_caller);
    while h.device.drain() {}
    narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
    if core::mem::take(&mut *DELIVERED.lock()) != expected {
        return Err("a later batch was delivered before the end of an earlier one");
    }
    Ok(())
}
fn smoke_cyw_native_two_receive_callers_deliver_in_order() -> TestResult {
    two_callers().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_two_receive_callers_deliver_in_order
);
type User = core::pin::Pin<Box<dyn Future<Output = ()> + Send>>;
/// A control request on another CPU can use the station while a batch is
/// delivered. The rest of the batch waits for it: each frame reaches the ring
/// and the stack once, in order.
fn station_in_use() -> Result<(), &'static str> {
    for point in [
        ReceivePoint::AfterFrameAllocation,
        ReceivePoint::BeforeCallback,
    ] {
        let h = Harness::new_features(true, None, None, Some((1, 0)))?;
        h.scan_and_associate(true)?;
        let expected: Vec<_> = (0..12).map(tagged).collect();
        for frame in &expected {
            h.bus.downlink(frame);
        }
        let user = Arc::new(IrqSafeSpinLock::new(None::<User>));
        let slot = user.clone();
        let device = h.device.clone();
        let calls = AtomicU64::new(0);
        *h.device.receive_hook.lock() = Some(Arc::new(move |at| {
            if at != point || calls.fetch_add(1, Ordering::AcqRel) != 3 {
                return;
            }
            let device = device.clone();
            let mut busy: User = Box::pin(async move {
                let _state = device.state.lock().await;
                core::future::pending::<()>().await;
            });
            let _ = busy.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            *slot.lock() = Some(busy);
        }));
        DELIVERED.lock().clear();
        narf_net::iface::install_rx_handler(second_caller);
        let first = h.device.receive_pass();
        let held = h.device.receive_pass();
        let early = DELIVERED.lock().len();
        *h.device.receive_hook.lock() = None;
        let busy = user.lock().take();
        drop(busy);
        while h.device.drain() {}
        narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
        let delivered = core::mem::take(&mut *DELIVERED.lock());
        if (first, held, early) != (Some(true), Some(false), 3) {
            return Err("the station in use did not stop the delivery");
        }
        let mut ring = Vec::new();
        {
            let mut slot = h.device.rx.lock();
            let frames = slot.as_mut().ok_or("receive ring")?;
            while let Ok(Some(frame)) = frames.try_recv() {
                ring.push(frame.payload().to_vec());
            }
        }
        if delivered != expected || ring != expected || !h.device.link_up() {
            return Err("a station in use lost, repeated or reordered received frames");
        }
    }
    Ok(())
}
fn smoke_cyw_native_receive_batch_waits_for_a_station_in_use() -> TestResult {
    station_in_use().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_receive_batch_waits_for_a_station_in_use
);
struct Wakes(AtomicU64);
impl alloc::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}
static WAITING: IrqSafeSpinLock<Option<(User, Arc<Wakes>)>> = IrqSafeSpinLock::new(None);
/// A receive handler that polls the worker during the delivery.
fn worker_beside(_: &str, frame: &mut [u8]) {
    if frame.get(12..14) != Some(&[0x88, 0xb5][..]) || WAITING.lock().is_some() {
        return;
    }
    let Some(device) = ACTIVE_TEST.lock().clone() else {
        return;
    };
    let mut worker: User = Box::pin(device.receive_worker());
    let wakes = Arc::new(Wakes(AtomicU64::new(0)));
    let waker = Waker::from(wakes.clone());
    let polled = worker.as_mut().poll(&mut Context::from_waker(&waker));
    if polled.is_pending() && wakes.0.load(Ordering::Acquire) == 0 {
        *WAITING.lock() = Some((worker, wakes));
    }
}
/// The worker neither runs on while another caller delivers nor misses the
/// frames that one leaves.
fn worker_waits() -> Result<(), &'static str> {
    let h = Harness::new_features(true, None, None, Some((1, 0)))?;
    h.scan_and_associate(true)?;
    for tag in 0..100 {
        h.bus.downlink(&tagged(tag));
    }
    WAITING.lock().take();
    narf_net::iface::install_rx_handler(worker_beside);
    h.device.drain();
    narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
    let (mut worker, wakes) = WAITING
        .lock()
        .take()
        .ok_or("the worker ran on during a delivery by another caller")?;
    if wakes.0.load(Ordering::Acquire) != 1 {
        return Err("the end of the delivery did not wake the worker");
    }
    for _ in 0..12 {
        let mut context = Context::from_waker(Waker::noop());
        if worker.as_mut().poll(&mut context).is_ready() {
            return Err("the receive worker ended");
        }
    }
    let mut received = 0;
    {
        let mut slot = h.device.rx.lock();
        let ring = slot.as_mut().ok_or("receive ring")?;
        while let Ok(Some(_)) = ring.try_recv() {
            received += 1;
        }
    }
    if received != 100 || !h.device.link_up() {
        return Err("the worker missed frames that another caller left");
    }
    Ok(())
}
fn smoke_cyw_native_worker_waits_for_another_receive_caller() -> TestResult {
    worker_waits().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_worker_waits_for_another_receive_caller
);
fn smoke_cyw_native_step_drains_napi_poll_weight_frames() -> TestResult {
    step_drains_napi_poll_weight_frames().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/cyw43439/ht20",
    smoke_cyw_native_step_drains_napi_poll_weight_frames
);
