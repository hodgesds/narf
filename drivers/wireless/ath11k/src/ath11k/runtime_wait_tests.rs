// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.

//! Ready-IRQ scheduling reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/net/wireless/ath/ath11k/wmi.c::ath11k_wmi_cmd_send,
//! pcic.c::ath11k_pcic_ext_grp_napi_poll, and
//! kernel/sched/completion.c::do_wait_for_common. Synthetic device fixtures
//! exercise the production Shared waits and aggregate RX owner. Bounded RX
//! delivery follows dp_rx.c::ath11k_dp_rx_process_received_packets at that
//! same reference; no Linux implementation is copied.
use super::*;
use core::sync::atomic::{AtomicBool, AtomicUsize};

/// An IRQ for another predicate cannot turn a bounded service pass into a
/// complete timeout's worth of work in a single Future::poll. The composed
/// device's DevIrq returns Ready on every wait and advances its fake clock.
fn smoke_ath11k_ready_irq_control_wait_yields_off_lock() -> TestResult {
    check(|| {
        let u = up(FwCfg::default())?;
        let calls = AtomicUsize::new(0);
        let ready = AtomicBool::new(false);
        let mut wait = heap_future(|| {
            u.shared.wait_until(5_000, |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                ready.load(Ordering::Acquire).then_some(7u32)
            })
        });
        let mut cx = Context::from_waker(Waker::noop());
        let before = NOW.load(Ordering::Relaxed);
        ensure!(
            wait.as_mut().poll(&mut cx).is_pending(),
            "ready IRQ swallowed the control poll"
        );
        ensure!(
            calls.load(Ordering::Relaxed) == 1,
            "one control poll ran multiple service passes"
        );
        ensure!(
            NOW.load(Ordering::Relaxed) - before <= runtime::SERVICE_SLICE_MS as u64,
            "control poll consumed its timeout before yielding"
        );
        ensure!(
            u.shared.try_lock().is_some(),
            "control yield retained the runtime lock"
        );
        ready.store(true, Ordering::Release);
        ensure!(
            wait.as_mut().poll(&mut cx) == Poll::Ready(Some(7)),
            "predicate completion lost after control yield"
        );
        drop(wait);
        let mut immediate = heap_future(|| u.shared.wait_until(0, |_| None::<()>));
        ensure!(
            immediate.as_mut().poll(&mut cx) == Poll::Ready(None),
            "zero-timeout wait must retain its one-pass completion"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ready_irq_control_wait_yields_off_lock
);

/// Recovery takes Rt out of Shared while awaiting CE/HTC/WMI. A second task
/// waiting for that slot must yield even if an unrelated IRQ is already ready;
/// otherwise it prevents the recovery owner from ever being polled again.
fn smoke_ath11k_ready_irq_runtime_slot_wait_allows_recovery_owner() -> TestResult {
    check(|| {
        let u = up(FwCfg::default())?;
        let mut recovery = heap_future(|| {
            u.shared
                .recover_device(FwNotice::Reset(MhiNotify::SysError), 0)
        });
        let mut cx = Context::from_waker(Waker::noop());
        ensure!(
            recovery.as_mut().poll(&mut cx).is_pending(),
            "CE bring-up did not return its service turn"
        );
        ensure!(
            u.shared.try_lock().is_none(),
            "recovery did not retain its detached runtime"
        );
        let mut waiting = heap_future(|| u.shared.lock());
        let before = NOW.load(Ordering::Relaxed);
        ensure!(
            waiting.as_mut().poll(&mut cx).is_pending(),
            "runtime slot waiter did not yield"
        );
        ensure!(
            NOW.load(Ordering::Relaxed) - before <= runtime::SERVICE_SLICE_MS as u64,
            "absent-slot wait repeated inside one poll"
        );
        ensure!(
            run!(recovery.as_mut()).is_ok(),
            "recovery owner could not finish after waiter yielded"
        );
        drop(recovery);
        let Poll::Ready(guard) = waiting.as_mut().poll(&mut cx) else {
            return Err("runtime slot waiter missed restored ownership");
        };
        ensure!(
            guard.core.state == CoreState::Ready,
            "restored runtime is not ready"
        );
        drop(guard);
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_ready_irq_runtime_slot_wait_allows_recovery_owner
);

/// Fill two real hardware-shaped REO destination rings from the posted refill
/// buffers. Each ring is its own Linux NAPI owner, so one locked step polls
/// both groups up to their own NAPI_BUDGET (bounded in total by
/// DP_SERVICE_BUDGET) instead of starving the later ring behind the first
/// ring's backlog for a whole executor turn.
fn smoke_ath11k_shared_rx_budget_rotates_between_backlogged_groups() -> TestResult {
    check(|| {
        let deep = DpRingSizes {
            reo_dst: 1024,
            rxdma_buf: 1024,
            ..SIZES
        };
        let u = up_sizes(wpa2_cfg(), deep)?;
        connect(&u)?;
        pump(&u, 2);
        let regs = HwRev::Wcn6855Hw21
            .params()
            .and_then(|p| p.regs)
            .ok_or("WCN6855 register map")?;
        let second_r0 = REO2SW1_R0 + regs.hal_reo2_ring_base_lsb - regs.hal_reo1_ring_base_lsb;
        let second_tp = REO2SW1_TP + regs.hal_reo2_ring_hp - regs.hal_reo1_ring_hp;
        let second =
            umac(u.dev.chip(), second_r0, second_tp, true).ok_or("second REO ring missing")?;
        let batch = runtime::NAPI_BUDGET as usize * 2;
        {
            let mut st = u.dev.st.borrow_mut();
            for i in 0..batch {
                st.rx_queue
                    .push_back(ipv4_frame(&OWN, &GW, 0, &(i as u16).to_be_bytes()));
            }
            u.dev.rx(&mut st);
            ensure!(st.rx_queue.is_empty(), "first ring backlog did not fit");
            let first = st.rings.reo;
            st.rings.reo = Some(second);
            for i in 0..batch {
                st.rx_queue.push_back(ipv4_frame(
                    &OWN,
                    &GW,
                    0,
                    &((i + batch) as u16).to_be_bytes(),
                ));
            }
            u.dev.rx(&mut st);
            ensure!(st.rx_queue.is_empty(), "second ring backlog did not fit");
            st.rings.reo = first;
            st.dp_pending |= (1 << 7) | (1 << 8);
        }
        let tp_first = u.dev.chip().reg(REO2SW1_TP);
        let tp_second = u.dev.chip().reg(second_tp);
        let before = run!(u.shared.lock()).stats;
        let service = || {
            let mut g = run!(u.shared.lock());
            g.service();
            for v in &mut g.vdevs {
                v.link.data_rx.clear();
            }
            g.stats
        };
        let first = service();
        ensure!(
            first.rx_data - before.rx_data == 2 * runtime::NAPI_BUDGET
                && first.rx_data - before.rx_data <= runtime::DP_SERVICE_BUDGET,
            "first step did not poll both RX groups to their own budget"
        );
        ensure!(
            u.dev.chip().reg(REO2SW1_TP) != tp_first && u.dev.chip().reg(second_tp) != tp_second,
            "later RX group starved behind earlier backlog"
        );
        ensure!(
            first.dp_napi_resched > before.dp_napi_resched,
            "full-budget groups were not retained for repoll"
        );
        let second = service();
        ensure!(
            second.rx_data - first.rx_data == 2 * runtime::NAPI_BUDGET
                && second.rx_data - first.rx_data <= runtime::DP_SERVICE_BUDGET,
            "second step did not poll both RX groups to their own budget"
        );
        let mut last = second;
        for _ in 0..8 {
            let next = service();
            ensure!(
                next.rx_data - last.rx_data <= runtime::DP_SERVICE_BUDGET,
                "subsequent RX pass exceeded the step bound"
            );
            last = next;
            if last.rx_data == before.rx_data + (batch * 2) as u32 {
                break;
            }
        }
        ensure!(
            last.rx_data == before.rx_data + (batch * 2) as u32,
            "deferred RX groups lost packets"
        );
        ensure!(
            last.rx_queue_full == before.rx_queue_full,
            "shared RX owner overflowed its staging queue"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_shared_rx_budget_rotates_between_backlogged_groups
);

/// Repeated TX/control service calls cannot outproduce the Ethernet delivery
/// owner. While its actual first RX batch is staged, hardware RX TP stays put
/// and TX completions continue; draining through the production consumer
/// admits the next bounded RX batch without another hardware edge.
fn smoke_ath11k_staged_rx_owns_next_service_allowance() -> TestResult {
    check(|| {
        let deep = DpRingSizes {
            reo_dst: 1024,
            rxdma_buf: 1024,
            ..SIZES
        };
        let u = up_sizes(wpa2_cfg(), deep)?;
        connect(&u)?;
        pump(&u, 2);
        let batch = runtime::NAPI_BUDGET as usize * 2;
        {
            let mut st = u.dev.st.borrow_mut();
            for i in 0..batch {
                st.rx_queue
                    .push_back(ipv4_frame(&OWN, &GW, 0, &(i as u16).to_be_bytes()));
            }
        }
        u.dev.step();
        let (before, staged, sampled) = {
            let mut g = run!(u.shared.lock());
            let before = g.stats;
            g.service();
            let staged = g.vdev(0).unwrap().link.data_rx.len();
            ensure!(
                staged > 0 && staged <= runtime::NAPI_BUDGET as usize,
                "first hardware RX batch did not stage a bounded delivery"
            );
            // Publish a real TCL frame while RX still awaits host delivery.
            g.tx_eth(&ipv4_frame(&GW, &OWN, 0, &[0x55]), false)
                .map_err(|_| "TX during staged RX failed")?;
            (before, staged, g.stats)
        };
        u.dev.step();
        let stopped_tp = u.dev.chip().reg(REO2SW1_TP);
        for _ in 0..8 {
            let mut g = run!(u.shared.lock());
            g.service();
            ensure!(
                g.vdev(0).unwrap().link.data_rx.len() == staged
                    && g.stats.rx_data == sampled.rx_data,
                "control/TX service grew an undelivered RX batch"
            );
            ensure!(
                g.stats.rx_queue_full == before.rx_queue_full,
                "staged RX overflowed before delivery"
            );
            ensure!(
                g.stats.tx_completed > sampled.tx_completed,
                "RX backpressure prevented real TX completion reclaim"
            );
            ensure!(
                u.dev.chip().reg(REO2SW1_TP) == stopped_tp,
                "hardware RX advanced without a delivery turn"
            );
        }
        let passes = run!(u.shared.lock()).stats.passes;
        ensure!(
            run!(u.shared.take_host_tx_done_for(0)).is_empty(),
            "unowned TX returned a host ticket"
        );
        ensure!(
            run!(u.shared.lock()).stats.passes == passes,
            "terminal collection performed another service pass"
        );
        let first = run!(u.shared.take_rx_for(0));
        ensure!(
            first.len() == staged,
            "production RX consumer could not drain prior staging"
        );
        {
            let mut g = run!(u.shared.lock());
            g.service();
            ensure!(
                !g.vdev(0).unwrap().link.data_rx.is_empty()
                    && g.stats.rx_data > sampled.rx_data
                    && g.stats.rx_data - sampled.rx_data <= runtime::NAPI_BUDGET,
                "RX did not resume after prior delivery drained"
            );
            ensure!(
                u.dev.chip().reg(REO2SW1_TP) != stopped_tp,
                "software repoll did not resume hardware RX"
            );
        }
        let mut delivered = first.len();
        for _ in 0..8 {
            delivered += run!(u.shared.take_rx_for(0)).len();
            if delivered == batch {
                break;
            }
        }
        ensure!(
            delivered == batch,
            "backpressured hardware RX lost a delivery"
        );
        ensure!(
            run!(u.shared.lock()).stats.rx_queue_full == before.rx_queue_full,
            "bounded delivery overflowed software RX staging"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_staged_rx_owns_next_service_allowance
);
