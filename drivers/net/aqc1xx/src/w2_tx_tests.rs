//! Fixtures for wave-2 lane tx: owned-frame TX mapped in place, and the
//! `SKBTX_HW_TSTAMP` request of an owned frame reaching `aq_ptp_xmit` and
//! `aq_ptp_tx_hwtstamp`.
//!
//! Expected values come from Linux 7.4-rc5: the B0 TXD words are
//! `hw_atl_b0_hw_ring_tx_xmit`'s (`buf_addr`, `ctl = len << 4 | TXD |
//! EOP | WB`, `ctl2 = len << 14`).

#![cfg(target_arch = "x86_64")]

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_driver_runtime::DomainId;
use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::{Frame, TxMeta, TxTiming};

use crate::hw::{AqHw, RegIo, AQ_HW_IRQ_MSIX, AQ_NIC_PTP_DPATH_UP};
use crate::nic::{AqNic, AqNicInner};
use crate::ptp::PtpSkb;
use crate::vec::AqVec;

/// A register file that remembers writes (unwritten registers read 0,
/// the hardware semaphores at `0x3A0..0x3C0` read free).
struct Regs(IrqSafeSpinLock<BTreeMap<u64, u32>>);

impl Regs {
    fn new() -> Arc<Self> {
        Arc::new(Self(IrqSafeSpinLock::new(BTreeMap::new())))
    }
    fn set(&self, off: u64, v: u32) {
        self.0.lock().insert(off, v);
    }
}

impl RegIo for Regs {
    fn read32(&self, off: u64) -> u32 {
        match self.0.lock().get(&off) {
            Some(v) => *v,
            None if (0x3A0..0x3C0).contains(&off) => 1,
            None => 0,
        }
    }
    fn write32(&self, off: u64, value: u32) {
        self.0.lock().insert(off, value);
    }
}

/// `HW_ATL_TDM_DESCDHD_ADR(ring)`.
const fn tx_head_reg(ring: u64) -> u64 {
    0x7C0C + ring * 0x40
}

/// An AQC107 (B0 ops) with one vector, one TC and a `txds`-descriptor TX
/// ring at hardware queue 0, its rings allocated and initialised as
/// `aq_nic_init` does, `real_num_tx_queues` 1 as `aq_nic_start` sets it,
/// and the TX queues started (`netif_tx_start_all_queues`).
fn b0_nic(regs: &Arc<Regs>, txds: u32) -> Option<Arc<AqNic>> {
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x07B1, 0)?;
    let r: Arc<dyn RegIo + Send + Sync> = regs.clone();
    let nic = Arc::new(AqNic::new(board, AqHw::new(r, board.caps), None, 1));
    nic.disable_timer_tasks();
    {
        let mut g = nic.lock();
        g.aq_nic_cfg_start(AQ_HW_IRQ_MSIX, 1, (0xFFFF, 0, 0), false);
        g.hw.cfg.tcs = 1;
        g.hw.cfg.txds = txds;
        g.hw.cfg.rxds = 16;
        let cfg = g.hw.cfg.clone();
        let ops = g.aq_hw_ops;
        g.aq_vec = (0..cfg.vecs).map(|i| AqVec::alloc(i, &cfg)).collect();
        let AqNicInner {
            aq_vec,
            aq_ring_tx,
            hw,
            ndev,
            ..
        } = &mut *g;
        for (i, v) in aq_vec.iter_mut().enumerate() {
            v.ring_alloc(i as u32, &cfg, aq_ring_tx, false).ok()?;
            let _ = v.init(ops, hw);
        }
        ndev.real_num_tx_queues = aq_vec.len() as u32 * u32::from(cfg.tcs);
        ndev.real_num_rx_queues = ndev.real_num_tx_queues;
    }
    crate::netdev::netif_tx_start_all_queues(&nic);
    Some(nic)
}

/// An owned frame of `bytes` starting `offset` bytes into its DMA buffer.
fn owned(bytes: &[u8], offset: u32) -> Option<Frame> {
    let off = offset as usize;
    let mut buf =
        narf_driver_runtime::alloc_coherent(off + bytes.len(), DomainId::DRIVER_0).ok()?;
    buf.as_mut_slice()[off..off + bytes.len()].copy_from_slice(bytes);
    Some(Frame::with_offset(buf, offset, bytes.len() as u32))
}

fn ring0<R>(nic: &AqNic, f: impl FnOnce(&crate::ring::AqRing) -> R) -> Option<R> {
    nic.with_ring0(true, |r| f(r))
}

/// The hardware completed up to `head`; one NAPI pass (`aq_vec_poll`:
/// head update, clean, queue state; then the wake pass).
fn complete(regs: &Regs, nic: &AqNic, head: u32) {
    regs.set(tx_head_reg(0), head);
    nic.aq_vec_napi_poll(0);
}

fn desc(nic: &AqNic, i: u32) -> [u32; 4] {
    ring0(nic, |r| [0, 1, 2, 3].map(|d| r.read_desc_dword(i, d))).unwrap_or([0; 4])
}

// ── owned frames ────────────────────────────────────────────────────

/// An owned frame is the skb: its descriptor points into its own DMA
/// buffer at the payload offset (no copy) and the EOP slot holds it until
/// the clean frees it; a frame the copy hook lends is copied.
fn smoke_aqc_w2_tx_owned_frame_mapped_in_place() -> TestResult {
    let regs = Regs::new();
    let Some(nic) = b0_nic(&regs, 512) else {
        return TestResult::Fail("B0 fixture");
    };
    let payload: Vec<u8> = (0..60u8).collect();
    let Some(f) = owned(&payload, 16) else {
        return TestResult::Fail("frame alloc");
    };
    let base = f.buf().dma_addr().raw();
    kt_assert_eq!(
        crate::netdev::aq_ndev_start_xmit_frame(&nic, f, &TxMeta::plain()),
        Ok(())
    );
    let w = desc(&nic, 0);
    kt_assert_eq!(u64::from(w[0]) | (u64::from(w[1]) << 32), base + 16);
    kt_assert_eq!(w[2], (60 << 4) | 0x1 | (1 << 21) | (1 << 27));
    kt_assert_eq!(w[3], 60 << 14);
    kt_assert_eq!(
        ring0(&nic, |r| r.copy_from_slot(0, 60)),
        Some(payload.clone())
    );
    complete(&regs, &nic, 1);
    kt_assert_eq!(
        ring0(&nic, |r| (r.stats.tx.packets, r.stats.tx.bytes, r.sw_head)),
        Some((1, 60, 1))
    );
    // The copy send hook: a copy of the lent bytes.
    let bytes = [0xA5u8; 100];
    kt_assert_eq!(
        crate::netdev::aq_ndev_start_xmit(&nic, &bytes, &TxMeta::plain()),
        Ok(())
    );
    kt_assert_eq!(
        ring0(&nic, |r| r.copy_from_slot(1, 100)),
        Some(bytes.to_vec())
    );
    kt_assert_eq!(desc(&nic, 1)[2], (100 << 4) | 0x1 | (1 << 21) | (1 << 27));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_tx_owned_frame_mapped_in_place
);

// ── TX hardware timestamps ──────────────────────────────────────────

/// `ETH_P_1588`, the rest zero: `aq_ndev_start_xmit` sends it to the PTP
/// ring while the PTP datapath is up.
fn ptp_frame() -> [u8; 60] {
    let mut f = [0u8; 60];
    f[12] = 0x88;
    f[13] = 0xF7;
    f
}

/// `HW_ATL_TDM_DESCDHD_ADR(8)`: the AQC113 PTP TX ring (one vector, so
/// the PTP rings sit at 8).
const PTP_TX_HEAD: u64 = 0x7E0C;

/// An owned frame's `SKBTX_HW_TSTAMP` (`TxTiming::timestamp_cookie`)
/// reaches `aq_ptp_xmit`, rides the skb ring and comes back with the
/// timestamp `aq_ptp_tx_hwtstamp` reads (raw `0x12_3456_789A` from the
/// written-back descriptor, `offset_egress` 0 before any link speed);
/// a frame the copy hook lends asks for none.
fn smoke_aqc_w2_tx_owned_frame_hw_timestamp_cookie() -> TestResult {
    let regs = Regs::new();
    let Some(board) = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x04C0, 0) else {
        return TestResult::Fail("AQC113 board");
    };
    let r: Arc<dyn RegIo + Send + Sync> = regs.clone();
    let mut hw = AqHw::new(r, board.caps);
    hw.chip_features = 0x0800_0000; // ATL_HW_CHIP_ANTIGUA
    let nic = Arc::new(AqNic::new(board, hw, None, 2));
    nic.disable_timer_tasks();
    {
        let mut g = nic.lock();
        g.aq_nic_cfg_start(AQ_HW_IRQ_MSIX, 1, (0xFFFF, 0, 0), false);
        g.hw.cfg.rxds = 16;
        g.hw.cfg.txds = 16;
        if crate::ptp::aq_ptp_init(&mut g, 1, Arc::downgrade(&nic)).is_err() || g.aq_ptp.is_none() {
            return TestResult::Fail("aq_ptp_init");
        }
        if crate::ptp::aq_ptp_ring_alloc(&mut g).is_err()
            || crate::ptp::aq_ptp_ring_init(&mut g).is_err()
            || crate::ptp::aq_ptp_ring_start(&mut g).is_err()
        {
            return TestResult::Fail("PTP rings");
        }
    }
    nic.flags_set(AQ_NIC_PTP_DPATH_UP);
    crate::netdev::netif_tx_start_all_queues(&nic);

    let r = (|| {
        let mut frame = owned(&ptp_frame(), 0).ok_or("frame alloc")?;
        frame.set_tx_timing(TxTiming {
            timestamp_cookie: Some(0xC0FFEE),
            ..TxTiming::default()
        });
        if crate::netdev::aq_ndev_start_xmit_frame(&nic, frame, &TxMeta::plain()).is_err() {
            return Err("owned PTP frame refused");
        }
        {
            let g = nic.lock();
            let p = g.aq_ptp.as_ref().ok_or("aq_ptp")?;
            if p.skb_ring.buf_len() != 1
                || p.skb_ring
                    .buff
                    .get(p.skb_ring.tail as usize)
                    .copied()
                    .flatten()
                    != Some(PtpSkb {
                        cookie: Some(0xC0FFEE),
                        len: 60,
                    })
            {
                return Err("SKBTX_HW_TSTAMP did not reach the skb ring");
            }
            let tx = p.ptp_tx.as_ref().ok_or("PTP TX ring")?;
            if !tx.buff_ring[0].request_ts {
                return Err("descriptor timestamp not requested");
            }
            // The hardware sends it and writes the timestamp back.
            tx.write_desc(0, [0x3456_789A, 0x12, (1 << 3) | (1 << 20), 0]);
        }
        regs.set(PTP_TX_HEAD, 1);
        let d = {
            let mut g = nic.lock();
            let mut out = Vec::new();
            crate::ptp::aq_ptp_poll(&mut g, 64, &mut out);
            crate::ptp::aq_ptp_take_deliveries(&mut g)
        };
        if d.tx_tstamps != [(0xC0FFEE, 0x12_3456_789A)] {
            return Err("TX timestamp not delivered to the cookie");
        }
        // A lent frame: no SKBTX_HW_TSTAMP.
        if crate::netdev::aq_ndev_start_xmit(&nic, &ptp_frame(), &TxMeta::plain()).is_err() {
            return Err("lent PTP frame refused");
        }
        let g = nic.lock();
        let p = g.aq_ptp.as_ref().ok_or("aq_ptp")?;
        if p.skb_ring
            .buff
            .get(p.skb_ring.tail as usize)
            .copied()
            .flatten()
            != Some(PtpSkb {
                cookie: None,
                len: 60,
            })
        {
            return Err("a lent frame asked for a timestamp");
        }
        Ok(())
    })();
    {
        let mut g = nic.lock();
        crate::ptp::aq_ptp_ring_stop(&mut g);
        crate::ptp::aq_ptp_unregister(&mut g);
        crate::ptp::aq_ptp_ring_deinit(&mut g);
        crate::ptp::aq_ptp_ring_free(&mut g);
        crate::ptp::aq_ptp_free(&mut g);
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_tx_owned_frame_hw_timestamp_cookie
);
