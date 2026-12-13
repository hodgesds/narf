// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Modified 2026-12-05: Linux ath11k dp_tx.c buffer/status ownership and
// mac80211/status.c per-skb free, reference b90c984d615e8ce2af96f5b1411a962d83fed2ad.
// Reuses NARF integration fixture/runtime, https://github.com/hodgesds/narf,
// drivers/wireless/ath11k/src/ath11k/integration_tests.rs at
// 8e16087caf54b97590fd0bb1ed7710d6ce8f2b80.

use super::*;

fn smoke_ath11k_host_owner_follows_actual_dp_terminal() -> TestResult {
    use crate::ath11k::dp_ring::{htt_comp, tqm};
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        let control = run!(u.shared.enqueue_eth_tx_status_for(0, eth.clone(), false))
            .map_err(|_| "control status enqueue")?;
        let cases = [
            TxRel::Tqm {
                reason: tqm::FRAME_ACKED,
                peer: AP_PEER_ID as u32,
                tries: 1,
            },
            TxRel::Tqm {
                reason: tqm::CMD_REMOVE_TX,
                peer: 0xffff,
                tries: 1,
            },
            TxRel::Htt {
                status: htt_comp::DROP,
                rssi: 0,
                peer: None,
            },
            TxRel::Htt {
                status: htt_comp::TTL,
                rssi: 0,
                peer: Some(AP_PEER_ID as u32),
            },
            TxRel::Htt {
                status: htt_comp::REINJ,
                rssi: 0,
                peer: None,
            },
            TxRel::Htt {
                status: htt_comp::INSPECT,
                rssi: 0,
                peer: None,
            },
        ];
        for (index, rel) in cases.into_iter().enumerate() {
            u.dev.st.borrow_mut().tx_rel = rel;
            let ticket = 100 + index as u64;
            run!(u
                .shared
                .enqueue_host_tx_batch_for(0, vec![(ticket, eth.clone())]));
            pump(&u, 3);
            ensure!(
                run!(u.shared.take_host_tx_done_for(0)) == vec![ticket],
                "real terminal did not return exactly its host owner"
            );
            ensure!(
                run!(u.shared.take_host_tx_done_for(0)).is_empty(),
                "terminal owner returned twice"
            );
            ensure!(
                run!(u.shared.lock()).vdev(0).unwrap().ack_frames.len() == 1,
                "ordinary data consumed requested-ACK IDs"
            );
        }
        ensure!(
            run!(u.shared.take_eth_tx_status_for(0, control)).is_some(),
            "host completion stole control-port status"
        );
        // An unused vdev rejects synchronously; the owner still terminates,
        // routed to its own vdev and requiring no future hardware interrupt.
        run!(u.shared.enqueue_host_tx_batch_for(2, vec![(999, eth)]));
        ensure!(
            run!(u.shared.take_host_tx_done_for(0)).is_empty(),
            "foreign vdev owner stolen"
        );
        ensure!(
            run!(u.shared.take_host_tx_done_for(2)) == vec![999],
            "immediate rejection lost owner"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_host_owner_follows_actual_dp_terminal
);

fn smoke_ath11k_host_owner_purge_drains_without_new_irq_or_id_scan() -> TestResult {
    use crate::ath11k::txq::{reason, TxQueues};
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        run!(u.shared.lock()).stop_queues(TxQueues::vif_queues(), reason::DRIVER);
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        run!(u
            .shared
            .enqueue_host_tx_batch_for(0, (0..130).map(|ticket| (ticket, eth.clone())).collect()));
        ensure!(
            run!(u.shared.lock()).purge_txqs_for(0) == 130,
            "not all software skbs purged"
        );
        let mut completed = run!(u.shared.take_host_tx_done_for(0));
        completed.sort_unstable();
        ensure!(
            completed == (0..130).collect::<Vec<_>>(),
            "known terminal owner waited for another IRQ/64-ID scan"
        );
        ensure!(
            run!(u.shared.lock()).vdev(0).unwrap().ack_frames.is_empty(),
            "data purge leaked requested IDs"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_host_owner_purge_drains_without_new_irq_or_id_scan
);

/// Dropping either await-based response owner abandons only its response.
/// The actual queued/HW frame reserves the ACK ID until terminal release;
/// Drop itself can run while Rt is locked and performs no service/IRQ work.
fn smoke_ath11k_requested_waiter_drop_preserves_live_id() -> TestResult {
    use crate::ath11k::txq::{reason, TxQueues};
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        run!(u.shared.lock()).stop_queues(TxQueues::vif_queues(), reason::DRIVER);
        let raw = run!(u.shared.enqueue_eth_tx_status_for(0, eth.clone(), false))
            .map_err(|_| "raw status enqueue")?;
        let mut waiting = heap_future(|| u.shared.send_eth_tx_status_for(0, &eth, 5_000));
        let mut cx = Context::from_waker(Waker::noop());
        ensure!(
            waiting.as_mut().poll(&mut cx).is_pending(),
            "stopped TX waiter did not suspend"
        );
        let id = {
            let g = run!(u.shared.lock());
            let id = g
                .vdev(0)
                .unwrap()
                .ack_frames
                .ids()
                .find(|id| *id != raw)
                .ok_or("waiter id absent")?;
            id
        };
        {
            let g = u.shared.try_lock().ok_or("waiter retained runtime lock")?;
            let passes = g.stats.passes;
            let now = NOW.load(Ordering::Relaxed);
            drop(waiting);
            ensure!(
                g.stats.passes == passes && NOW.load(Ordering::Relaxed) == now,
                "Future Drop ran device/IRQ service"
            );
        }
        {
            let mut g = run!(u.shared.lock());
            g.service();
            ensure!(
                g.vdev(0).unwrap().ack_frames.find(id).is_some(),
                "dropped waiter recycled still-queued id"
            );
            ensure!(g.purge_txqs_for(0) == 2, "queued raw/waiter frames missing");
            let vdev = g.vdev(0).unwrap();
            ensure!(
                vdev.ack_frames.find(id).is_none(),
                "purge leaked abandoned waiter id"
            );
            ensure!(
                vdev.ack_frames.find(raw).is_some(),
                "waiter cancellation stole raw owner"
            );
        }
        ensure!(
            run!(u.shared.take_eth_tx_status_for(0, raw)).is_some(),
            "raw terminal response lost"
        );
        run!(u.shared.lock()).wake_queues(TxQueues::vif_queues(), reason::DRIVER);

        // Probe submits directly to DP. Withhold the fake device's wait so
        // cancellation happens while hardware still owns its coherent DMA.
        u.dev.pause_wait.store(true, Ordering::Release);
        let mut probe = heap_future(|| u.shared.probe_ap_for(0, 5_000));
        ensure!(
            probe.as_mut().poll(&mut cx).is_pending(),
            "hardware probe did not suspend"
        );
        let probe_id = run!(u.shared.lock())
            .vdev(0)
            .unwrap()
            .ack_frames
            .ids()
            .next()
            .ok_or("probe id absent")?;
        drop(probe);
        {
            let mut g = run!(u.shared.lock());
            g.service();
            ensure!(
                g.vdev(0).unwrap().ack_frames.find(probe_id).is_some(),
                "probe Drop freed hardware-owned id"
            );
        }
        u.dev.pause_wait.store(false, Ordering::Release);
        pump(&u, 3);
        ensure!(
            run!(u.shared.lock()).vdev(0).unwrap().ack_frames.is_empty(),
            "hardware terminal leaked cancelled probe id"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_requested_waiter_drop_preserves_live_id
);

/// The response can become terminal while its Future is suspended. Dropping
/// it before the next poll must release that queued response without needing
/// another hardware completion, and must not affect a separate raw-ID owner.
fn smoke_ath11k_requested_waiter_drop_after_terminal() -> TestResult {
    use crate::ath11k::txq::{reason, TxQueues};
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        run!(u.shared.lock()).stop_queues(TxQueues::vif_queues(), reason::DRIVER);
        u.dev.pause_wait.store(true, Ordering::Release);
        let mut waiting = heap_future(|| u.shared.send_eth_tx_status_for(0, &eth, 5_000));
        let mut cx = Context::from_waker(Waker::noop());
        ensure!(
            waiting.as_mut().poll(&mut cx).is_pending(),
            "stopped waiter did not suspend"
        );
        let id = run!(u.shared.lock())
            .vdev(0)
            .unwrap()
            .ack_frames
            .ids()
            .next()
            .ok_or("waiter id absent")?;
        let raw = run!(u.shared.enqueue_eth_tx_status_for(0, eth.clone(), false))
            .map_err(|_| "raw owner")?;
        {
            let mut g = run!(u.shared.lock());
            g.wake_queues(TxQueues::vif_queues(), reason::DRIVER);
            g.tx_push_for(0);
        }
        u.dev.step();
        {
            let mut g = run!(u.shared.lock());
            g.service();
            ensure!(
                g.vdev(0)
                    .unwrap()
                    .ack_status
                    .iter()
                    .any(|(known, _)| *known == id),
                "waiter's terminal response not queued"
            );
            let passes = g.stats.passes;
            drop(waiting);
            ensure!(
                g.stats.passes == passes,
                "post-terminal Drop ran service under runtime lock"
            );
            g.service();
            let vdev = g.vdev(0).unwrap();
            ensure!(
                vdev.ack_frames.find(id).is_none()
                    && !vdev.ack_status.iter().any(|(known, _)| *known == id),
                "post-terminal cancellation stranded response/id"
            );
            ensure!(
                vdev.ack_frames.find(raw).is_some(),
                "post-terminal cancellation stole raw response"
            );
        }
        u.dev.pause_wait.store(false, Ordering::Release);
        ensure!(
            run!(u.shared.take_eth_tx_status_for(0, raw)).is_some(),
            "raw terminal response disappeared"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_requested_waiter_drop_after_terminal
);

/// Explicit raw-ID cancellation follows the same live-skb rule. A firmware
/// notification that retains the DMA buffer cannot permit ID reuse; only its
/// later real terminal may retire that abandoned response.
fn smoke_ath11k_raw_status_cancel_retains_hardware_reservation() -> TestResult {
    use crate::ath11k::dp_ring::htt_comp;
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        u.dev.st.borrow_mut().tx_rel = TxRel::Htt {
            status: htt_comp::MEC_NOTIFY,
            rssi: 0,
            peer: None,
        };
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        let old = run!(u.shared.enqueue_eth_tx_status_for(0, eth.clone(), false))
            .map_err(|_| "raw enqueue")?;
        pump(&u, 3);
        let descriptor = {
            let st = u.dev.st.borrow();
            let tx = st.tcl_tx.last().ok_or("old TCL frame absent")?;
            buf_addr_get(tx.desc[1], tx.desc[2]).1
        };
        let cancelled = [old];
        run!(u.shared.cancel_eth_tx_status_for(0, &cancelled));
        ensure!(
            run!(u.shared.lock())
                .vdev(0)
                .unwrap()
                .ack_frames
                .find(old)
                .is_some(),
            "cancel recycled an in-flight raw ID"
        );
        let new =
            run!(u.shared.enqueue_eth_tx_status_for(0, eth, false)).map_err(|_| "new raw owner")?;
        ensure!(new != old, "new owner reused live cancelled raw ID");
        {
            let mut st = u.dev.st.borrow_mut();
            let ring = st.rings.wbm.as_mut().ok_or("WBM ring absent")?;
            ensure!(
                ring.produce(
                    u.dev.chip(),
                    &wbm_tqm_rate(descriptor, 0, 0, 1, 40, AP_PEER_ID as u32, 0, 0)
                ),
                "old raw terminal injection"
            );
            st.dp_pending |= 1;
            st.tx_rel = TxRel::default();
        }
        pump(&u, 3);
        ensure!(
            run!(u.shared.lock())
                .vdev(0)
                .unwrap()
                .ack_frames
                .find(old)
                .is_none(),
            "terminal leaked abandoned raw reservation"
        );
        ensure!(
            run!(u.shared.take_eth_tx_status_for(0, new)).is_some(),
            "old terminal stole new raw response"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_raw_status_cancel_retains_hardware_reservation
);

/// A retiring vif's handoff cannot outlive its RX consumer and permanently
/// suppress a sibling's NAPI progress. A stale hardware peer is also rejected
/// after detach, before it can recreate the removed delivery backlog.
fn smoke_ath11k_retired_vdev_discards_rx_without_stalling_sibling() -> TestResult {
    use crate::ath11k::dp_ring::VifTx;
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let delivered = ipv4_frame(&OWN, &GW, 0, &[0x71]);
        {
            let mut g = run!(u.shared.lock());
            for vdev in &mut g.vdevs {
                vdev.link.data_rx.clear();
            }
            let retired = g.vdev_mut(1).ok_or("second vdev unavailable")?;
            retired.link.own = OWN;
            retired.link.vif = Some(VifTx::attach(1, 0, false));
            retired.link.data_rx.push_back((vec![0xa5; 60], false));
        }
        {
            let mut st = u.dev.st.borrow_mut();
            st.rx_queue.push_back(delivered.clone());
            u.dev.rx(&mut st);
        }
        {
            let mut g = run!(u.shared.lock());
            let received = g.stats.rx_data;
            g.service();
            ensure!(
                g.stats.rx_data == received,
                "new RX reaped before previous consumer finished"
            );
            g.detach_vdev(1);
            ensure!(
                g.vdev(1).unwrap().link.data_rx.is_empty() && g.vdev(1).unwrap().link.vif.is_none(),
                "retired vif retained receive ownership"
            );
            g.service();
            let sibling: Vec<_> = g.vdev_mut(0).unwrap().link.data_rx.drain(..).collect();
            ensure!(
                sibling.iter().any(|(frame, _)| *frame == delivered),
                "retired backlog prevented actual sibling REO delivery"
            );
            let old_peer =
                g.dp.peers
                    .iter_mut()
                    .find(|peer| peer.peer_id == AP_PEER_ID)
                    .ok_or("AP peer absent")?;
            old_peer.vdev_id = 1;
        }
        {
            let mut st = u.dev.st.borrow_mut();
            st.rx_queue.push_back(ipv4_frame(&OWN, &GW, 0, &[0x72]));
            u.dev.rx(&mut st);
        }
        {
            let mut g = run!(u.shared.lock());
            let rejected = g.stats.rx_dropped_not_ours;
            g.service();
            ensure!(
                g.stats.rx_dropped_not_ours > rejected
                    && g.vdev(1).unwrap().link.data_rx.is_empty(),
                "late stopped-vif RX recreated an orphan handoff"
            );
            g.dp.peers
                .iter_mut()
                .find(|peer| peer.peer_id == AP_PEER_ID)
                .unwrap()
                .vdev_id = 0;
        }
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_retired_vdev_discards_rx_without_stalling_sibling
);

fn smoke_ath11k_native_ready_irq_worker_yields_each_turn() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let mut worker = heap_future(|| u.netdev.clone().run());
        let mut cx = Context::from_waker(Waker::noop());
        ensure!(
            worker.as_mut().poll(&mut cx).is_pending(),
            "native RX worker consumed ready-IRQ turns in one poll"
        );
        ensure!(
            u.shared.try_lock().is_some(),
            "native worker yield retained runtime ownership"
        );
        drop(worker);
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_native_ready_irq_worker_yields_each_turn
);

/// A removed/reused vif slot may allocate the same numeric requested ID.
/// Its suspended old waiter must fail as retired rather than consuming the
/// replacement's response, and old Drop must not abandon that new owner.
fn smoke_ath11k_requested_waiter_cannot_cross_vdev_slot_reuse() -> TestResult {
    use crate::ath11k::dp_ring::VifTx;
    use crate::ath11k::txq::{reason, TxQueues, TxStatus, ACK_ID_END, ACK_ID_START};
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        ensure!(
            u.shared.reserve_vdev() == Some(1) && u.shared.prepare_vdev_slot(1),
            "second vif reservation"
        );
        {
            let mut g = run!(u.shared.lock());
            let old = g.vdev_mut(1).unwrap();
            old.link.own = OWN;
            old.link.vif = Some(VifTx::attach(1, 0, false));
            old.link.bss = Some(BSSID);
            old.link.authorized = true;
            old.txq.stop(TxQueues::vif_queues(), reason::DRIVER);
        }
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        let mut waiting = heap_future(|| u.shared.send_eth_tx_status_for(1, &eth, 5_000));
        let mut cx = Context::from_waker(Waker::noop());
        ensure!(
            waiting.as_mut().poll(&mut cx).is_pending(),
            "old vif waiter did not suspend"
        );
        let old_id = run!(u.shared.lock())
            .vdev(1)
            .unwrap()
            .ack_frames
            .ids()
            .next()
            .ok_or("old id absent")?;
        run!(u.shared.lock()).detach_vdev(1);
        u.shared.release_vdev(1);
        ensure!(
            u.shared.reserve_vdev() == Some(1) && u.shared.prepare_vdev_slot(1),
            "vif slot not reusable after detach"
        );
        let expected = TxStatus {
            acked: true,
            dropped: false,
            ack_signal: Some(-42),
        };
        let replacement = {
            let mut g = run!(u.shared.lock());
            let fresh = g.vdev_mut(1).unwrap();
            let id = fresh
                .ack_frames
                .alloc(None, ACK_ID_START, ACK_ID_END)
                .map_err(|_| "replacement id")?;
            fresh.finish_ack_status(id, expected);
            id
        };
        ensure!(
            replacement == old_id,
            "fixture did not reuse numeric requested ID"
        );
        ensure!(
            waiting.as_mut().poll(&mut cx) == Poll::Ready(Err(runtime::ENODEV)),
            "old waiter consumed replacement vif response"
        );
        drop(waiting);
        ensure!(
            run!(u.shared.take_eth_tx_status_for(1, replacement)) == Some(expected),
            "old waiter Drop abandoned new raw owner"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_requested_waiter_cannot_cross_vdev_slot_reuse
);

fn smoke_ath11k_tx_backlog_held_in_txq_and_refilled_on_completion() -> TestResult {
    check(|| {
        let u = up(wpa2_cfg())?;
        connect(&u)?;
        let eth = ipv4_frame(&GW, &OWN, 0, &[1]);
        // Far more than the fixture's 8-entry TCL ring (7 usable) and
        // than one dequeue round may hand the hardware: the rest must
        // stay in the software TXQ, not be dequeued and freed.
        run!(u
            .shared
            .enqueue_host_tx_batch_for(0, (0..40).map(|ticket| (ticket, eth.clone())).collect()));
        ensure!(
            run!(u.shared.lock()).vdev(0).unwrap().txq.backlog() != 0,
            "backlog was not held in the software TXQ"
        );
        ensure!(
            run!(u.shared.lock()).stats.tx_queue_dropped == 0,
            "held backlog was dropped instead of queued"
        );
        // No further enqueue: completions alone must refill the
        // hardware until every owner terminates exactly once.
        let mut completed = Vec::new();
        for _ in 0..40 {
            pump(&u, 1);
            completed.extend(run!(u.shared.take_host_tx_done_for(0)));
            if completed.len() == 40 {
                break;
            }
        }
        completed.sort_unstable();
        ensure!(
            completed == (0..40).collect::<Vec<_>>(),
            "completion refill did not drain the held backlog"
        );
        ensure!(
            run!(u.shared.lock()).vdev(0).unwrap().txq.backlog() == 0
                && run!(u.shared.lock()).stats.tx_queue_dropped == 0,
            "drained backlog left residue or drops"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath11k",
    smoke_ath11k_tx_backlog_held_in_txq_and_refilled_on_completion
);
