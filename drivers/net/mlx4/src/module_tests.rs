// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use crate::module_test_support as hw;
use core::sync::atomic::Ordering;

/// Resolve an Ethernet frame through the model's actual WRITE_MCG entries.
/// These byte positions come from Linux struct mlx4_mgm, independently of
/// the driver's encoder. A miss may fall through only to its own default.
fn receive_qpn(m: &hw::Model, dest: [u8; 6]) -> Option<u32> {
    let multicast = dest[0] & 1 != 0;
    let mut index = if m.mlx4_hash_collision || !multicast {
        40
    } else {
        50
    };
    for _ in 0..2 {
        let Some(entry) = m.mlx4_groups.get(&index) else {
            break;
        };
        assert_eq!(hw::be32(&entry[4..]), (1 << 30) | 1);
        if entry[21] == 1 && entry[23] == if multicast { 0 } else { 2 } && entry[26..32] == dest {
            return Some(hw::be32(&entry[32..]));
        }
        index = hw::be32(entry) >> 6;
        if index == 0 {
            break;
        }
    }
    let default = (1 << 16) | if multicast { 0 } else { 2 };
    m.mlx4_groups.get(&default).map(|e| {
        assert_eq!(hw::be32(&e[4..]), (1 << 30) | 1);
        hw::be32(&e[32..])
    })
}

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
    const DEPTH: usize = 1024;
    const CQ_DEPTH: usize = 2 * DEPTH;
    const USABLE_TX: usize = DEPTH - (2048 / 64 + 1);
    hw::MODEL.lock().unwrap().setup_mlx4();
    assert_eq!(crate::register(), 0);
    assert_eq!(hw::probe(1), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!((m.speed, m.duplex), (10_000, 2));
        assert!(m.tx_queue && m.budgeted);
        assert_eq!(m.tx_ring_len, USABLE_TX as u32 + 1);
        assert!(m.retain);
        assert_eq!(
            m.mapped_fw_pages, 8193,
            "32 MiB + one page crosses 32 VPM boundaries"
        );
        assert_eq!(m.commands.iter().filter(|c| c.0 == 0xfff).count(), 33);
        assert!(m.freed > 33, "completed command mailboxes must be freed");
        assert!(m.rx.is_empty(), "empty CQ must not fabricate packets");
        // A doorbell names only the QP. Hardware follows the ownership
        // phase to find the end of the posted send descriptors.
        let blocks = 1usize << ((m.qp_context[0x0a] >> 3) & 0x0f);
        for slot in 0..blocks {
            // SAFETY: the model owns the live SQ described by this QP.
            let stamp = unsafe { ((m.wq_cpu + slot * 64) as *const u32).read() };
            assert_eq!(stamp, u32::MAX, "unposted TX block {slot} is device-owned");
        }
        assert_eq!(blocks, DEPTH);
        assert_eq!(1usize << (m.qp_context[9] >> 3 & 15), DEPTH);
        assert_eq!(1usize << (m.cq_context[0x0c] & 31), CQ_DEPTH);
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
            [512, 640, 768],
            "EQ, 16-page CQ and 20-page QP have disjoint order-aligned MTT ranges"
        );
        for (base, cpu, pages) in [(640, m.cq_cpu, 16), (768, m.wq_cpu, 20)] {
            for page in 0..pages {
                let entry = m.mtt_base + base + page * 8;
                let phys = m.icm[&(entry & !4095)] + (entry & 4095);
                // SAFETY: the HCA model owns this live MTT page.
                let pte = unsafe { m.ptr(phys).cast::<u64>().read_unaligned() }.to_be();
                assert_eq!(pte & 1, 1);
                assert_eq!(m.ptr(pte & !1) as usize, cpu + page as usize * 4096);
            }
        }
        assert!(
            !m.commands.contains(&(0xc, 0x101)),
            "A0 RQP_CALC in B0 mode"
        );
        let port_start = m.commands.iter().position(|c| c.0 == 9).unwrap();
        assert!(m.commands[port_start..].contains(&(0x48, 1)));
        let qpn = hw::be32(&m.qp_context[0x10..]);
        assert_eq!(receive_qpn(&m, [2, 1, 2, 3, 4, 5]), Some(qpn));
        assert_eq!(receive_qpn(&m, [0xff; 6]), Some(qpn));
        assert_eq!(receive_qpn(&m, [0x33, 0x33, 0, 0, 0, 1]), Some(qpn));
        assert_eq!(receive_qpn(&m, [2, 1, 2, 3, 4, 6]), None);
        assert_eq!(hw::be32(&m.mlx4_groups[&40]) >> 6, 128);
    }
    // A failed periodic QUERY_PORT returns no new port state. Withdrawing
    // carrier here would deactivate the live device's transmit queue.
    let query_port = crate::mlx4::cmd::CmdOp::QueryPort as u16;
    let before = {
        let mut m = hw::MODEL.lock().unwrap();
        m.fail_op = query_port;
        m.commands.len()
    };
    hw::CLOCK.fetch_add(1_000_000_000, Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(&m.commands[before..], &[(query_port, 1)]);
        assert!(m.carrier, "unavailable port sample withdrew carrier");
        assert_eq!((m.speed, m.duplex), (10_000, 2));
        m.fail_op = 0;
    }
    for link_down in [true, false] {
        hw::MODEL.lock().unwrap().mlx4_link_down = link_down;
        hw::CLOCK.fetch_add(1_000_000_000, Ordering::Relaxed);
        assert_eq!(hw::poll(1), 0);
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.carrier, !link_down, "fresh port sample must take effect");
    }
    let mut frame = [0u8; 60];
    // Padded ARP reply from a gateway to this port's unicast address.
    frame[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame[6..12].copy_from_slice(&[0x86, 0x43, 0x42, 0xa5, 0x25, 0x61]);
    frame[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
    frame.copy_within(6..12, 22);
    frame[28..32].copy_from_slice(&[192, 168, 1, 1]);
    frame.copy_within(0..6, 32);
    frame[38..42].copy_from_slice(&[192, 168, 3, 12]);
    // TX has no Ethernet padding in the staging buffer. The gateway's IPv4
    // address occupies the final four bytes of the request.
    let request: [u8; 42] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 1, 2, 3, 4, 5, // Ethernet addresses
        8, 6, 0, 1, 8, 0, 6, 4, 0, 1, // EtherType and ARP request header
        2, 1, 2, 3, 4, 5, 192, 168, 3, 12, // sender
        0, 0, 0, 0, 0, 0, 192, 168, 1, 1, // target
    ];
    assert_eq!(hw::transmit(1, &request), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(
            receive_qpn(&m, frame[..6].try_into().unwrap()),
            Some(hw::be32(&m.qp_context[0x10..])),
            "only an HCA-steered frame can produce the RX completion"
        );
        assert_eq!(
            m.reg(3, 128 * 4096 + 0x14).swap_bytes(),
            hw::be32(&m.qp_context[0x10..]) << 8,
            "send doorbell must be written on the QP's non-EQ UAR page"
        );
        // SAFETY: the test owns the model and its mapped DMA allocations; pointers and sizes refer to live buffers.
        let sq = unsafe { core::slice::from_raw_parts(m.wq_cpu as *const u8, 32) };
        assert_eq!(hw::be32(sq), 0xa);
        assert_eq!(
            hw::be32(&sq[8..]),
            0x0e,
            "raw Ethernet send must inhibit ICRC and request a completion"
        );
        assert_eq!(hw::be32(&sq[16..]), request.len() as u32);
        let source = m.ptr(hw::be64(&sq[24..]));
        // SAFETY: source points into the live TX staging slot owned by the model.
        let staged = unsafe { core::slice::from_raw_parts(source, request.len()) };
        assert_eq!(staged, request);
        // The RQ follows the whole SQ in the QP MTT.
        let offset =
            (u64::from(m.qp_context[0xcb]) << 32) | u64::from(hw::be32(&m.qp_context[0xcc..]));
        let entry = m.mtt_base + offset + (DEPTH * 64 / 4096) as u64 * 8;
        let bus = m.icm[&(entry & !4095)] + (entry & 4095);
        // SAFETY: the model owns the mapped MTT and receive queue pages.
        let pte = unsafe { m.ptr(bus).cast::<u64>().read_unaligned() }.to_be();
        assert_eq!(pte & 1, 1, "RQ translation must be present");
        // SAFETY: the translated page contains the first receive WQE.
        let rq = unsafe { core::slice::from_raw_parts(m.ptr(pte & !1), 16) };
        let rx = m.ptr(hw::be64(&rq[8..]));
        let db = m.ptr(hw::be64(&m.qp_context[0xa0..]));
        assert_eq!(
            // SAFETY: the test owns the model and its mapped DMA allocations; pointers and sizes refer to live buffers.
            u32::from_be(unsafe { db.cast::<u32>().read() }),
            DEPTH as u32,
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
    assert_eq!(hw::drain(1), 1);
    assert_eq!(hw::drain(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx[0], frame);
    // A hardware-owned error must wait for the owner bit, including when
    // the following CQE is already ready. Error RX reposts the buffer and
    // error TX returns the outstanding slot without delivering either frame.
    for _ in 1..USABLE_TX {
        assert_eq!(hw::transmit(1, &frame), 0);
    }
    assert_eq!(hw::transmit(1, &frame), -11);
    {
        let m = hw::MODEL.lock().unwrap();
        // SAFETY: slots 1 and 2 are in the model's live shared CQ.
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
    assert_eq!(hw::poll(1), 1);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 1);
    assert_eq!(hw::transmit(1, &frame), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx.len(), 1, "error CQEs never deliver RX packets");
        let db = m.ptr(hw::be64(&m.qp_context[0xa0..]));
        assert_eq!(
            // SAFETY: the model owns the mapped 4-byte receive doorbell.
            unsafe { u32::from_be(db.cast::<u32>().read()) },
            DEPTH as u32 + 2
        );
    }
    // Drive both SQ phases and wrap the CQ while keeping all available staging
    // buffers in use. Check the publication boundary seen by prefetch.
    for done in 1..=CQ_DEPTH as u16 + 1 {
        let ci = usize::from(done) + 2; // CQEs 0..2 above included two receives.
        {
            let m = hw::MODEL.lock().unwrap();
            // SAFETY: one aligned live CQE in the model's 128-entry ring.
            let cqe = unsafe {
                core::slice::from_raw_parts_mut((m.cq_cpu + (ci % CQ_DEPTH) * 32) as *mut u8, 32)
            };
            cqe.fill(0);
            cqe[24..26].copy_from_slice(&done.to_be_bytes());
            cqe[31] = 0x40 | if ci & CQ_DEPTH != 0 { 0x80 } else { 0 };
        }
        assert_eq!(hw::poll(1), 1);
        let packet = if done & 1 == 0 {
            &request[..]
        } else {
            &frame[..]
        };
        assert_eq!(hw::transmit(1, packet), 0);
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_completed, usize::from(done) + 1);
        assert_eq!(m.tx_pending.len(), USABLE_TX);
        let owner_opcode = |index: usize| {
            // SAFETY: one aligned TXBB in the live send queue.
            unsafe { u32::from_be(((m.wq_cpu + (index % DEPTH) * 64) as *const u32).read()) }
        };
        let phase = |index: usize| ((index / DEPTH) as u32 & 1) << 31;
        let posted = usize::from(done) + USABLE_TX;
        assert_eq!(owner_opcode(posted), phase(posted) | 0xa);
        let next = posted + 1;
        assert_ne!(
            owner_opcode(next) & (1 << 31),
            phase(next),
            "unposted WQE became visible"
        );
        let previous = usize::from(done) - 1;
        assert_eq!(owner_opcode(previous), phase(previous) | 0x7fff_ffff);
    }
    // After crossing both owner phases, retire a backlog of variable-size
    // sends over two budgeted polls. The mock KABI checks FIFO byte totals.
    let first_wqe = CQ_DEPTH + 2;
    {
        let m = hw::MODEL.lock().unwrap();
        for wqe in first_wqe..first_wqe + 65 {
            let ci = wqe + 2;
            // SAFETY: one live CQ entry in the model's mapped DMA buffer.
            let entry = unsafe {
                core::slice::from_raw_parts_mut((m.cq_cpu + (ci % CQ_DEPTH) * 32) as *mut u8, 32)
            };
            entry.fill(0);
            entry[24..26].copy_from_slice(&(wqe as u16).to_be_bytes());
            entry[31] = 0x40 | if ci & CQ_DEPTH != 0 { 0x80 } else { 0 };
        }
        // Put two receives from distinct posted RQ slots after the last send.
        // Their lengths and payloads differ so a repeated slot is observable.
        for (index, packet) in [request.as_slice(), frame.as_slice()]
            .into_iter()
            .enumerate()
        {
            let slot = 2 + index; // Slots 0 and 1 already completed above.
            let ci = first_wqe + 65 + 2 + index;
            // SAFETY: the model owns the live RQ, its posted packet buffers, and CQ.
            unsafe {
                let rq = core::slice::from_raw_parts(
                    (m.wq_cpu + DEPTH * 64 + slot * 16) as *const u8,
                    16,
                );
                let buffer = m.ptr(hw::be64(&rq[8..]));
                core::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
                let entry = core::slice::from_raw_parts_mut(
                    (m.cq_cpu + (ci % CQ_DEPTH) * 32) as *mut u8,
                    32,
                );
                entry.fill(0);
                entry[20..24].copy_from_slice(&(packet.len() as u32).to_be_bytes());
                entry[24..26].copy_from_slice(&(slot as u16).to_be_bytes());
                entry[31] = if ci & CQ_DEPTH != 0 { 0x80 } else { 0 };
            }
        }
    }
    assert_eq!(hw::poll(1), 1);
    assert_eq!(hw::MODEL.lock().unwrap().tx_pending.len(), USABLE_TX - 64);
    assert_eq!(hw::poll(1), 1);
    assert_eq!(hw::MODEL.lock().unwrap().tx_pending.len(), USABLE_TX - 65);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx.len(), 3);
        assert_eq!(m.rx[1], request);
        assert_eq!(m.rx[2], frame);
        let db = m.ptr(hw::be64(&m.qp_context[0xa0..]));
        assert_eq!(
            // SAFETY: this is the model's live, aligned receive doorbell.
            unsafe { u32::from_be(db.cast::<u32>().read()) },
            DEPTH as u32 + 4
        );
    }
    // `mlx4_suspend` gives every object back to the software, and `mlx4_resume`
    // loads the HCA from scratch once the function was reset.
    let (before, freed) = {
        let mut m = hw::MODEL.lock().unwrap();
        m.mlx4_reset_done = false;
        (m.commands.len(), m.freed)
    };
    assert_eq!(hw::suspend(), 0);
    let asleep = {
        let m = hw::MODEL.lock().unwrap();
        let ops: std::vec::Vec<u16> = m.commands[before..].iter().map(|c| c.0).collect();
        // CLOSE_PORT, 2RST_QP, HW2SW_CQ, HW2SW_EQ, HW2SW_MPT and CLOSE_HCA,
        // UNMAP_ICM of each table, UNMAP_ICM_AUX and UNMAP_FA.
        assert_eq!(ops[..6], [0x00a, 0x021, 0x017, 0x014, 0x00f, 0x008]);
        assert_eq!(ops[6..20], [0xff9; 14]);
        assert_eq!(ops[20..], [0xffb, 0xffe]);
        assert!(!m.carrier && !m.tx_running && m.tx_pending.is_empty());
        m.commands.len()
    };
    hw::CLOCK.fetch_add(1_000_000_000, Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0, "a sleeping device keeps its poller");
    assert_eq!(hw::transmit(1, &frame), -100);
    assert_eq!(hw::drain(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().commands.len(), asleep);
    assert_eq!(hw::resume(), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.mlx4_reset_done && m.carrier && m.tx_running);
        assert!(m.freed - freed > 8193, "the firmware area was not freed");
        let qpn = hw::be32(&m.qp_context[0x10..]);
        assert_eq!(receive_qpn(&m, [2, 1, 2, 3, 4, 5]), Some(qpn));
    }
    assert_eq!(hw::transmit(1, &request), 0);
    // A command that times out after bring-up leaves the controller failed.
    hw::MODEL.lock().unwrap().stuck_hcr = true;
    hw::CLOCK.fetch_add(1_000_000_000, Ordering::Relaxed);
    hw::STEP.store(1_000_000, Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0);
    assert!(!hw::MODEL.lock().unwrap().carrier);
    assert_eq!(hw::poll(1), -5);

    // Fresh model HCR after previous controller: cold interface at zero.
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
        m.mlx4_hash_collision = false;
    }
    assert_eq!(hw::probe(9), 0);
    assert!(hw::MODEL.lock().unwrap().commands.contains(&(0x56, 0)));
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(hw::be32(&m.mlx4_groups[&40]), 0);
        assert_eq!(hw::be32(&m.mlx4_groups[&50]), 0);
    }
    // A refused steering command cannot publish a carrier-only interface.
    hw::MODEL.lock().unwrap().fail_op = 0x26;
    assert_ne!(hw::probe(10), 0);
    assert_eq!(hw::MODEL.lock().unwrap().commands.last(), Some(&(0xa, 1)));
    let before = {
        let mut m = hw::MODEL.lock().unwrap();
        m.fail_op = 0;
        m.mlx4_vep_steering = 2; // UC only does not qualify for B0.
        m.commands.len()
    };
    assert_eq!(hw::probe(11), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.commands[before..].contains(&(0xc, 0x101)));
        assert!(!m.commands[before..].iter().any(|&(op, _)| op == 0x26));
    }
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
