use crate::module_test_support as hw;
use core::sync::atomic::Ordering;

#[test]
fn linux_qp_context_layout() {
    // Offsets/size measured with offsetof/sizeof on the actual structs in
    // /usr/src/linux/include/linux/mlx4/qp.h, not from NARF's encoder.
    let ctx = crate::mlx4::qp::build_qp_context(&crate::mlx4::qp::QpEthParams {
        pd: 4,
        uar_index: 128,
        cqn_send: 0x1234,
        cqn_recv: 0x5678,
        mtt_base: 0x12_3456_7800,
        log_page_size: 3,
        log_rq_size: 5,
        log_rq_stride: 4,
        log_sq_size: 4,
        log_sq_stride: 6,
        port: 2,
        db_rec_addr: 0x1234_5678_9008,
    });
    assert_eq!(ctx[0x38], 0xc3, "Linux pri_path.sched_queue offset");
    assert_eq!(ctx.len(), 248, "Linux sizeof(mlx4_qp_context)");
    assert_eq!(ctx[0x20], 1);
    assert_eq!(ctx[0x25], 0, "IPv6 flow-label byte must stay zero");
    assert_eq!(hw::be32(&ctx[0x7c..]), 0x1234);
    assert_eq!(hw::be32(&ctx[0x9c..]), 0x5678);
    assert_eq!(hw::be64(&ctx[0xa0..]), 0x1234_5678_9008);
    assert_eq!(hw::be32(&ctx[0xc0..]), 1 << 30);
    assert_eq!(ctx[0xc8], 3);
    assert_eq!(ctx[0xcb], 0x12);
    assert_eq!(hw::be32(&ctx[0xcc..]), 0x3456_7800);
    assert!(
        ctx[0x44..0x70].iter().all(|&b| b == 0),
        "alternate path must stay zero"
    );
}

#[test]
fn module_linux_pf_bringup_large_firmware_packets_and_stalled_commands() {
    hw::MODEL.lock().unwrap().setup_mlx4();
    assert_eq!(crate::register(), 0);
    assert_eq!(hw::probe(1), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert!(m.retain);
        assert_eq!(
            m.mapped_fw_pages, 8193,
            "32 MiB + one page crosses 32 VPM boundaries"
        );
        assert_eq!(m.commands.iter().filter(|c| c.0 == 0xfff).count(), 33);
        assert!(m.freed > 33, "completed command mailboxes must be freed");
        assert!(m.rx.is_empty(), "empty CQ must not fabricate packets");
        assert!(m.mlx4_reset_done && m.mlx4_page_size_set);
        assert_eq!(
            m.catas_reads, 0,
            "error-buffer reads stay off the success path"
        );
        assert!(!m.commands.iter().any(|&(op, _)| op == 0x11));
        assert_eq!(
            hw::be32(&m.cq_context[0x0c..]) & 0x00ff_ffff,
            128,
            "CQ must skip all EQ doorbell pages, not just firmware's two UARs"
        );
        assert_eq!(
            hw::be32(&m.qp_context[0x0c..]) & 0x00ff_ffff,
            128,
            "QP context must use the same non-EQ UAR as the CQ"
        );
        assert_eq!(
            m.mtt.keys().copied().collect::<std::vec::Vec<_>>(),
            [512, 520, 528],
            "EQ, CQ and QP translations follow 64 reserved eight-byte entries"
        );
        assert!(
            m.commands.contains(&(0xc, 0x101)),
            "RX steering is required"
        );
    }
    let frame = [0xadu8; 60];
    assert_eq!(hw::transmit(1, &frame), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(
            m.reg(3, 128 * 4096 + 0x14).swap_bytes(),
            hw::be32(&m.qp_context[0x10..]) << 8,
            "send doorbell must be written on the QP's non-EQ UAR page"
        );
        // Linux SQ stride > RQ stride: SQ first, RQ at 16 * 64.
        // SAFETY: the test owns the model and its mapped DMA allocations; pointers and sizes refer to live buffers.
        let sq = unsafe { core::slice::from_raw_parts(m.wq_cpu as *const u8, 32) };
        assert_eq!(hw::be32(sq), 0xa);
        assert_eq!(
            hw::be32(&sq[8..]),
            12,
            "software checksummed frames request no offload"
        );
        let source = m.ptr(hw::be64(&sq[24..]));
        // SAFETY: the test owns the model and its mapped DMA allocations; pointers and sizes refer to live buffers.
        assert_eq!(unsafe { core::slice::from_raw_parts(source, 60) }, frame);
        // SAFETY: the test owns the model and its mapped DMA allocations; pointers and sizes refer to live buffers.
        let rq = unsafe { core::slice::from_raw_parts((m.wq_cpu + 1024) as *const u8, 16) };
        let rx = m.ptr(hw::be64(&rq[8..]));
        let db = m.ptr(hw::be64(&m.qp_context[0xa0..]));
        assert_eq!(
            // SAFETY: the test owns the model and its mapped DMA allocations; pointers and sizes refer to live buffers.
            u32::from_be(unsafe { db.cast::<u32>().read() }),
            32,
            "RQ producer uses unshifted QPC address"
        );
        // SAFETY: the test owns the model and its mapped DMA allocations; pointers and sizes refer to live buffers.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), rx, frame.len());
            let cqe = m.cq_cpu as *mut u8;
            core::ptr::copy_nonoverlapping(60u32.to_be_bytes().as_ptr(), cqe.add(0x14), 4);
            cqe.add(31).write(0); // received WQE 0, owner phase 0.
        }
    }
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx[0], frame);
    // A hardware-owned error must wait for the owner bit, including when
    // the following CQE is already ready. Error RX reposts the buffer and
    // error TX returns the outstanding slot without delivering either frame.
    for _ in 1..16 {
        assert_eq!(hw::transmit(1, &frame), 0);
    }
    assert_ne!(hw::transmit(1, &frame), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        // SAFETY: slots 1 and 2 are in the model's live 128-entry CQ.
        let entries = unsafe { core::slice::from_raw_parts_mut((m.cq_cpu + 32) as *mut u8, 64) };
        entries[0x14..0x18].copy_from_slice(&60u32.to_be_bytes());
        entries[0x18..0x1a].copy_from_slice(&1u16.to_be_bytes());
        entries[26..28].copy_from_slice(&[0xa4, 0x05]);
        entries[31] = 0x9e; // phase 1, still owned by hardware
        entries[32 + 26..32 + 28].copy_from_slice(&[0xb4, 0x10]);
        entries[63] = 0x5e; // send error, WQE 0
    }
    assert_eq!(hw::poll(1), 0);
    assert_ne!(hw::transmit(1, &frame), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        // SAFETY: as above, release slot 1 to the software consumer.
        unsafe { ((m.cq_cpu + 32 + 31) as *mut u8).write(0x1e) };
    }
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::transmit(1, &frame), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx.len(), 1, "error CQEs never deliver RX packets");
        let db = m.ptr(hw::be64(&m.qp_context[0xa0..]));
        // SAFETY: the model owns the mapped 4-byte receive doorbell.
        assert_eq!(unsafe { u32::from_be(db.cast::<u32>().read()) }, 34);
    }
    // Fresh model HCR after previous completed toggle: cold interface at zero.
    for (token, stuck, stale) in [(2, true, false), (3, false, true)] {
        {
            let mut m = hw::MODEL.lock().unwrap();
            m.regs.insert((1, 0x80698), 0);
            m.stuck_hcr = stuck;
            m.stale_toggle = stale;
        }
        hw::STEP.store(1_000_000, Ordering::Relaxed);
        let before = hw::CLOCK.load(Ordering::Relaxed);
        let freed = hw::MODEL.lock().unwrap().freed;
        assert_ne!(hw::probe(token), 0);
        assert!(
            hw::CLOCK.load(Ordering::Relaxed) - before < 11_000_000_000,
            "bounded HCR timeout"
        );
        assert_eq!(
            hw::MODEL.lock().unwrap().freed,
            freed,
            "timed out mailbox must remain pinned"
        );
    }
    // A required SET_PORT failure cannot be published as a working interface.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.regs.insert((1, 0x80698), 0);
        m.stuck_hcr = false;
        m.stale_toggle = false;
        m.fail_op = 0xc;
        m.fw_pages = 1;
    }
    hw::STEP.store(100, Ordering::Relaxed);
    assert_ne!(hw::probe(4), 0);
    // Failed Linux page-size configuration must stop before QUERY_DEV_CAP.
    let before = {
        let mut m = hw::MODEL.lock().unwrap();
        m.fail_op = 0x34;
        m.commands.len()
    };
    assert_ne!(hw::probe(5), 0);
    assert!(!hw::MODEL.lock().unwrap().commands[before..]
        .iter()
        .any(|&(op, _)| op == 3));
    // Reset refusal must not reach any firmware command.
    let before = {
        let mut m = hw::MODEL.lock().unwrap();
        m.fail_mlx4_reset = true;
        m.commands.len()
    };
    assert_ne!(hw::probe(6), 0);
    assert_eq!(hw::MODEL.lock().unwrap().commands.len(), before);
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.fail_mlx4_reset = false;
        m.fail_op = 0x16;
    }
    assert_ne!(hw::probe(7), 0);
    assert_eq!(hw::MODEL.lock().unwrap().catas_reads, 2);
    // Firmware with SYS_EQS requires the INIT_HCA sentinel and QUERY_FUNC
    // reservations; its physical EQ table is independent of the PF quota.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.fail_op = 0;
        m.sys_eqs = 512;
    }
    assert_eq!(hw::probe(9), 0);
    assert!(hw::MODEL.lock().unwrap().commands.contains(&(0x56, 0)));
    // A firmware buffer crossing the BAR boundary is never dereferenced.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.fail_op = 0x16;
        m.catas_offset = 1024 * 1024 - 4;
    }
    assert_ne!(hw::probe(8), 0);
    assert_eq!(hw::MODEL.lock().unwrap().catas_reads, 2);
    // Sparse cMPT banks are indexed by type in bits 25:24, per Linux.
    let cap = crate::mlx4::fw::DevCap {
        cmpt_entry_sz: 32,
        ..Default::default()
    };
    let layout = crate::mlx4::icm::make_layout(&cap, &Default::default());
    let regions = layout.regions();
    assert_eq!(regions[1].0 - regions[0].0, 32 << 24);
    assert_eq!(regions[3].0 - regions[0].0, 3 * (32 << 24));
    assert!(regions.iter().map(|r| r.1).sum::<u64>() < 10 * 1024 * 1024);
}
