// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Expected values follow Linux v6.8 drivers/net/ethernet/amazon/ena/.
// Linux kernel credits: see LICENSES.md.

//! ENA smokes: the encoders, and the driver on a device in software.

mod model;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_drivers_net_core::dim::{Dim, Sample, RX_USECS};
use narf_io::DmaDevice;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::bypass::classifier::{
    XdpAction, XdpDevice, XdpFrame, XdpProgInfo, XdpProgram, NETDEV_XDP_ACT_NDO_XMIT,
    XDP_XMIT_FLUSH,
};
use narf_net::iface::{DeviceConfig, DeviceControl};
use narf_net::nic::{self, NicControl};
use narf_net::txq::{TxBackpressure, TxRefusal};
use narf_net::{Frame, L4CsumKind, RxHashType, TxMeta};

use self::model::{llq, peek, Model, State, MAC};
use crate::adapter::Adapter;
use crate::com::ComError;
use crate::hw::{
    self, event, feature, flow, opcode, LlqFeature, LlqLayout, Offloads, ResetReason, RxCompletion,
    RxStatus, TxDesc, TxHeaders,
};
use crate::netdev::{self, Moderation, Poller, Port};
use crate::packet::{rx_meta, TxPlan};
use crate::ring::{TxError, RX_BUFFER};
use crate::xdp::{self, EnaXdp};

const EVERYTHING: Offloads = Offloads { tx: 0x7F, rx: 0xF };
const NOTHING: Offloads = Offloads { tx: 0, rx: 0 };
const SEC: u64 = 1_000_000_000;

// ── encoders ──────────────────────────────────────────────────────────

fn smoke_ena_encodings() -> TestResult {
    let caps = hw::Caps(5 << 1 | 48 << 8 | 7 << 16);
    kt_assert_eq!(caps.reset_timeout_ms(), 500);
    kt_assert_eq!((caps.dma_width(), caps.admin_timeout_ms()), (48, 700));

    let e = hw::create_cq(hw::Direction::Tx, 1024, 3, 0x1234_5678_9000);
    kt_assert_eq!(e[..8], [0, 0, 3, 0, 0x20, 2, 0, 4]);
    kt_assert_eq!(
        e[8..20],
        [3, 0, 0, 0, 0, 0x90, 0x78, 0x56, 0x34, 0x12, 0, 0]
    );
    let e = hw::create_sq(hw::Direction::Rx, hw::Placement::Host, 7, 256, 0xABC0_0000);
    kt_assert_eq!(e[2..12], [1, 0, 0x40, 0, 1, 1, 7, 0, 0, 1]);
    kt_assert_eq!(e[12..18], [0, 0, 0xC0, 0xAB, 0, 0]);
    // A queue in the device has no address, and pushes its completions.
    let e = hw::create_sq(
        hw::Direction::Tx,
        hw::Placement::Device,
        7,
        256,
        0xABC0_0000,
    );
    kt_assert_eq!(e[4..8], [0x20, 0, 3, 1]);
    kt_assert_eq!(e[12..18], [0; 6]);

    // Request ids and lengths are split over the descriptor's words.
    let desc = TxDesc {
        addr: 0xABCD_1234_5678,
        len: 1514,
        header_len: 54,
        req_id: 0x83FF,
        first: true,
        ..TxDesc::default()
    };
    let d = desc.encode(true);
    kt_assert_eq!(hw::get32(&d, 0), 1514 | 0x20 << 16 | 0x1D << 24);
    kt_assert_eq!(hw::get32(&d, 4), 0x3FF << 22);
    kt_assert_eq!(hw::get32(&d, 8), 0x1234_5678);
    kt_assert_eq!(hw::get32(&d, 12), 54 << 24 | 0xABCD);
    kt_assert_eq!(TxDesc::decode(&d), (desc, true));
    let headers = TxHeaders {
        mss: 8948,
        l3_offset: 18,
        l3_len: 20,
        l4_words: 8,
    };
    kt_assert_eq!(
        TxHeaders::decode(&headers.encode(false)),
        Some((headers, false))
    );
    kt_assert_eq!(TxHeaders::decode(&d), None);

    let r = hw::rx_desc(0xABCD_1234_5678, 4096, 5, true);
    kt_assert_eq!(r[..6], [0, 0x10, 0, 0x1D, 5, 0]);
    kt_assert_eq!(r[8..14], [0x78, 0x56, 0x34, 0x12, 0xCD, 0xAB]);

    kt_assert_eq!(hw::intr_control(32, 4, true), 32 | 4 << 15 | 1 << 30);
    kt_assert_eq!(hw::numa_config(3), 0x8000_0003);
    let info = hw::host_info(0x0318, 8, "7.0", 0);
    kt_assert_eq!(hw::get32(&info, 0), 1);
    kt_assert_eq!((hw::get16(&info, 186), hw::get16(&info, 188)), (0x0318, 8));
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_encodings);

/// The bus lets the driver at a device that the firmware or another kernel has
/// used, for it resets the device first.
fn smoke_ena_takes_a_used_device() -> TestResult {
    let declared = narf_bus::reset_audit::declaration_of("ena");
    kt_assert_eq!(declared, Some(narf_bus::ResetDeclaration::DriverResets));
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_takes_a_used_device);

fn smoke_ena_queue_memory_layouts() -> TestResult {
    let feature = |accel, burst| LlqFeature::decode(&llq(accel, burst));
    let Some(small) = LlqLayout::negotiate(&feature(0, 0), false) else {
        return TestResult::Fail("ena: a usual queue memory was refused");
    };
    kt_assert_eq!((small.entry_size, small.max_header()), (128, 96));
    kt_assert_eq!((small.descs_per_entry, small.burst), (8, 0));
    kt_assert!(!small.no_meta_cache);
    let Some(large) = LlqLayout::negotiate(&feature(3, 4096), true) else {
        return TestResult::Fail("ena: large entries were refused");
    };
    kt_assert_eq!((large.entry_size, large.max_header()), (256, 224));
    kt_assert_eq!((large.no_meta_cache, large.burst), (true, 16));
    // What the device lacks is settled for; headers elsewhere are not.
    let mut f = feature(0, 0);
    f.entry_size = 1;
    kt_assert_eq!(
        LlqLayout::negotiate(&f, true).map(|l| l.entry_size),
        Some(128)
    );
    f.stride = 1;
    kt_assert_eq!(
        LlqLayout::negotiate(&f, false).map(|l| l.descs_per_entry),
        Some(1)
    );
    f.header_location = 2;
    kt_assert_eq!(LlqLayout::negotiate(&f, false), None);
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_queue_memory_layouts);

// ── frames ────────────────────────────────────────────────────────────

/// An Ethernet frame of TCP or UDP over IPv4 or IPv6 with `len` bytes of
/// data. The L4 checksum is left out.
fn packet(udp: bool, ipv6: bool, len: usize) -> Vec<u8> {
    let l4 = if udp { 8 } else { 20 };
    let mut b = Vec::new();
    b.extend([2, 0, 0, 0, 0, 1]);
    b.extend(MAC);
    let protocol = if udp { 17 } else { 6 };
    if ipv6 {
        b.extend([0x86, 0xDD, 0x60, 0, 0, 0]);
        b.extend(((l4 + len) as u16).to_be_bytes());
        b.extend([protocol, 64]);
        b.extend([0xFD; 32]);
    } else {
        b.extend([8, 0, 0x45, 0]);
        b.extend(((20 + l4 + len) as u16).to_be_bytes());
        b.extend([0, 1, 0x40, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    }
    b.extend([0x30, 0x39, 0, 80]);
    if udp {
        b.extend(((8 + len) as u16).to_be_bytes());
        b.extend([0, 0]);
    } else {
        b.extend([0, 0, 0, 1, 0, 0, 0, 2, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
    }
    b.extend((0..len).map(|i| i as u8));
    b
}

fn ones(b: &[u8]) -> u16 {
    let mut sum: u32 = b
        .chunks(2)
        .map(|c| u32::from(c[0]) << 8 | c.get(1).map_or(0, |b| u32::from(*b)))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

/// The sum over an IPv4 packet's pseudo header and L4 part; all ones when
/// its checksum is right.
fn l4_sum(b: &[u8]) -> u16 {
    let mut all = b[26..34].to_vec();
    all.extend([0, b[23]]);
    all.extend(((b.len() - 34) as u16).to_be_bytes());
    all.extend(&b[34..]);
    ones(&all)
}

fn smoke_ena_transmit_plans() -> TestResult {
    let csum = |kind| TxMeta::with_csum(kind);
    // Nothing to do, for any protocol.
    let mut plain = packet(false, false, 10);
    let Some(p) = TxPlan::new(&plain, &TxMeta::plain(), EVERYTHING, 1500) else {
        return TestResult::Fail("ena: a plain frame was refused");
    };
    kt_assert!(!p.touches_frame() && p.headers.is_none());

    // The device goes on from the pseudo header's sum.
    let Some(p) = TxPlan::new(&plain, &csum(L4CsumKind::Tcp), EVERYTHING, 1500) else {
        return TestResult::Fail("ena: a checksum was refused");
    };
    kt_assert_eq!((p.offload.l3, p.offload.l4), (hw::L3_IPV4, hw::L4_TCP));
    kt_assert!(p.offload.l4_csum && p.offload.l4_partial && p.offload.dont_fragment);
    kt_assert!(!p.offload.tso && !p.offload.l3_csum);
    kt_assert_eq!(
        p.headers,
        Some(TxHeaders {
            mss: 0,
            l3_offset: 14,
            l3_len: 20,
            l4_words: 0
        })
    );
    p.write_headers(&mut plain);
    let mut pseudo = plain[26..34].to_vec();
    pseudo.extend([0, 6, 0, 30]);
    kt_assert_eq!(plain[50..52], ones(&pseudo).to_be_bytes());

    // A device that can't: the whole checksum, here.
    let mut soft = packet(true, false, 11);
    let Some(p) = TxPlan::new(&soft, &csum(L4CsumKind::Udp), NOTHING, 1500) else {
        return TestResult::Fail("ena: a software checksum was refused");
    };
    kt_assert!(p.headers.is_none() && !p.offload.l4_csum);
    p.write_headers(&mut soft);
    kt_assert_eq!(l4_sum(&soft), 0xFFFF);

    // Segmentation, with a VLAN tag in the frame.
    let mut long = packet(false, true, 8000);
    long.splice(12..12, [0x81, 0, 0, 5]);
    let Some(p) = TxPlan::new(&long, &TxMeta::with_tso(1400), EVERYTHING, 1500) else {
        return TestResult::Fail("ena: a segmented frame was refused");
    };
    kt_assert!(p.offload.tso && p.offload.l4_csum && !p.offload.l4_partial);
    kt_assert!(!p.offload.l3_csum);
    kt_assert_eq!(p.offload.l3, hw::L3_IPV6);
    kt_assert_eq!(
        p.headers,
        Some(TxHeaders {
            mss: 1400,
            l3_offset: 18,
            l3_len: 40,
            l4_words: 5
        })
    );

    // Frames that can't go out as asked.
    let refused = |b: &[u8], m: &TxMeta, can| TxPlan::new(b, m, can, 1500).is_none();
    kt_assert!(refused(&long, &TxMeta::plain(), EVERYTHING));
    kt_assert!(refused(&long, &TxMeta::with_tso(1400), NOTHING));
    kt_assert!(refused(&long, &TxMeta::with_tso(1460), EVERYTHING));
    kt_assert!(refused(&long, &TxMeta::with_tso(0), EVERYTHING));
    kt_assert!(refused(&soft, &csum(L4CsumKind::Tcp), EVERYTHING));
    kt_assert!(refused(&soft[..38], &csum(L4CsumKind::Udp), EVERYTHING));
    kt_assert!(refused(&[0; 13], &TxMeta::plain(), EVERYTHING));
    let mut fragment = soft.clone();
    fragment[20] = 0x20;
    kt_assert!(refused(&fragment, &csum(L4CsumKind::Udp), EVERYTHING));
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_transmit_plans);

/// What `status` says of a packet, with checksums believed.
fn told(status: u32) -> (bool, bool, RxHashType) {
    let c = RxCompletion {
        status: RxStatus(status),
        hash: 7,
        ..RxCompletion::default()
    };
    let m = rx_meta(&c, true);
    (m.csum_l3, m.csum_l4, m.rx_hash_type)
}

const TCP4_GOOD: u32 = 8 | 12 << 8 | 1 << 16;

fn smoke_ena_receive_checksums() -> TestResult {
    kt_assert_eq!(told(TCP4_GOOD), (true, true, RxHashType::L4));
    kt_assert_eq!(told(11 | 13 << 8 | 1 << 16), (false, true, RxHashType::L4));
    kt_assert_eq!(told(TCP4_GOOD | 1 << 14), (false, false, RxHashType::L4));
    kt_assert_eq!(told(TCP4_GOOD | 1 << 13), (false, false, RxHashType::L4));
    kt_assert_eq!(told(8 | 12 << 8), (false, false, RxHashType::L4));
    kt_assert_eq!(told(TCP4_GOOD | 1 << 15), (false, false, RxHashType::None));
    kt_assert_eq!(told(8), (false, false, RxHashType::None));
    let c = RxCompletion {
        status: RxStatus(TCP4_GOOD),
        ..RxCompletion::default()
    };
    kt_assert!(!rx_meta(&c, false).csum_l4);
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_receive_checksums);

/// Delays climb while the traffic gains from it, and come back when it
/// falls away.
fn smoke_ena_adaptive_delay() -> TestResult {
    let mut dim = Dim::default();
    kt_assert_eq!(dim.usecs(), RX_USECS[1]);
    let mut now = Sample::default();
    // 64 interrupts a millisecond, `load` packets with them.
    let mut run = |dim: &mut Dim, load: u32| {
        now.time_ns += 1_000_000;
        now.events = now.events.wrapping_add(64);
        now.packets = now.packets.wrapping_add(load);
        now.bytes = now.bytes.wrapping_add(load * 1500);
        dim.sample(now)
    };
    kt_assert_eq!(run(&mut dim, 0), None);
    let mut highest = 0;
    for round in 1..40 {
        if let Some(usecs) = run(&mut dim, round * round * 10) {
            kt_assert!(RX_USECS.contains(&usecs));
            highest = highest.max(usecs);
        }
    }
    kt_assert_eq!(highest, RX_USECS[4]);
    // Steady traffic leaves it alone.
    for _ in 0..30 {
        run(&mut dim, 1000);
    }
    let settled = dim.usecs();
    for _ in 0..5 {
        run(&mut dim, 1000);
    }
    kt_assert_eq!(dim.usecs(), settled);
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_adaptive_delay);

// ── the driver on the model ───────────────────────────────────────────

/// The model reaches DMA memory by physical address.
fn dma_is_physical() -> bool {
    narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain
}

fn adapter(model: &Arc<Model>, cpus: u16) -> Result<Adapter, ComError> {
    let revision = u8::from(!model.with(|s| s.readless));
    let dma = DmaDevice::coherent().with_pci_default_masks();
    Adapter::new(model.clone(), model.clone(), dma, revision, 0x0318, cpus)
}

/// A port on a model, taken apart when dropped.
struct Rig {
    model: Arc<Model>,
    port: TcbArc<Port>,
    pollers: Vec<IrqSafeSpinLock<Poller>>,
}

impl Rig {
    /// An adapter for four processors, up.
    fn new(change: impl FnOnce(&mut State)) -> Option<Self> {
        let model = Model::new(change);
        let dev = adapter(&model, 4).ok()?;
        dev.start_events();
        let (port, _frames) = netdev::adopt(dev, None);
        port.dev.open().ok()?;
        let pollers = (0..port.dev.queues.len())
            .map(|q| IrqSafeSpinLock::new(Poller::new(&port, q)))
            .collect();
        Some(Self {
            model,
            port,
            pollers,
        })
    }
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        self.model.with(f)
    }
    fn poll(&self, q: usize) -> (u32, bool) {
        // Taken out, so that no lock is held while frames are delivered.
        let mut p = Poller::new(&self.port, q);
        core::mem::swap(&mut p, &mut self.pollers[q].lock());
        let r = self.port.poll(&mut p, 64);
        core::mem::swap(&mut p, &mut self.pollers[q].lock());
        r
    }
    /// Poll queue `q` until it is empty; the frames received.
    fn drain(&self, q: usize) -> u32 {
        let mut n = 0;
        loop {
            let (got, more) = self.poll(q);
            n += got;
            if !more {
                return n;
            }
        }
    }
    fn sent(&self) -> Vec<model::Sent> {
        self.with(|s| core::mem::take(&mut s.sent))
    }
    /// A frame, straight to queue `q`.
    fn send(&self, q: u16, bytes: &[u8], meta: TxMeta) -> Result<(), TxRefusal> {
        self.port.try_xmit_copy(q, bytes, meta, None)
    }
    fn stat(&self, name: &str) -> Option<u64> {
        let stats = self.port.statistics().ok()?;
        stats.iter().find(|s| s.name == name).map(|s| s.value)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        netdev::forget(&self.port);
    }
}

macro_rules! rig {
    ($e:expr) => {{
        if !dma_is_physical() {
            return TestResult::Skip("the device model needs physical DMA addresses");
        }
        match $e {
            Some(r) => r,
            None => return TestResult::Fail("ena: bring-up on the model failed"),
        }
    }};
}

fn smoke_ena_model_probe() -> TestResult {
    let r = rig!(Rig::new(|_| {}));
    let shape = r.port.dev.shape();
    kt_assert_eq!(
        (shape.max_queues, shape.max_tx, shape.max_rx),
        (4, 1024, 1024)
    );
    kt_assert_eq!((shape.rx_descs, shape.delay_unit), (4, Some(2)));
    kt_assert_eq!(r.port.dev.mac, MAC);
    let (mtu, events, info, queues) =
        r.with(|s| (s.mtu, s.events, s.host_info, (s.tx_queues(), s.rx_queues())));
    kt_assert_eq!((mtu, events), (1500, event::ALL));
    kt_assert_eq!(peek(info + 4, 4), b"NARF");
    kt_assert_eq!((queues.0.len(), queues.1.len()), (4, 4));
    // One vector for a pair, the first one being the device's own.
    let vectors: Vec<_> = r.with(|s| {
        s.rx_queues()
            .iter()
            .map(|q| s.cqs[&s.sqs[q].cq].vector)
            .collect()
    });
    kt_assert_eq!(vectors, [1, 2, 3, 4]);
    // Every ring full of buffers but for the entry that tells full from
    // empty, every interrupt let through.
    kt_assert!(r.with(|s| s.rx_queues().iter().all(|q| s.posted(*q) == 1023)));
    kt_assert_eq!(r.with(|s| s.unmasked.len()), 4);
    // The hash spreads over the receive queues, in turn.
    let (table, rx) = r.with(|s| (s.table, s.rx_queues()));
    kt_assert!(table
        .iter()
        .enumerate()
        .all(|(i, q)| *q == u32::from(rx[i % 4])));
    kt_assert_eq!(r.with(|s| s.fields[flow::NOT_IP]), 3);

    // Down again: nothing is left in the device.
    kt_assert!(r.port.dev.close().is_ok());
    kt_assert!(r.with(|s| s.sqs.is_empty() && s.cqs.is_empty()));
    kt_assert_eq!(
        r.send(0, &[0; 60], TxMeta::plain()),
        Err(TxRefusal::Dropped)
    );

    // Registers read directly, and the older way to say how many queues.
    let old = Model::new(|s| {
        s.readless = false;
        s.features &= !(1 << feature::MAX_QUEUES_EXT);
        s.queues = 2;
        s.dma_bits = 40;
    });
    match adapter(&old, 64) {
        Ok(dev) => kt_assert_eq!(dev.shape().max_queues, 2),
        Err(_) => return TestResult::Fail("ena: an older device was refused"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_probe);

/// Devices not to be used are left reset, or off the bus.
fn smoke_ena_model_refusals() -> TestResult {
    if !dma_is_physical() {
        return TestResult::Skip("the device model needs physical DMA addresses");
    }
    let refused = |change: fn(&mut State), why| {
        let model = Model::new(change);
        let e = adapter(&model, 4).err();
        let (resets, master) = model.with(|s| (s.resets.clone(), s.master));
        e == Some(why) && master && resets.last() == Some(&(ResetReason::InitError as u32))
    };
    kt_assert!(refused(|s| s.mac = [1, 0, 0, 0, 0, 1], ComError::BadAnswer));
    kt_assert!(refused(|s| s.dma_bits = 24, ComError::BadAnswer));
    kt_assert!(refused(|s| s.max_mtu = 100, ComError::BadAnswer));
    kt_assert!(refused(|s| s.depth = 8, ComError::Invalid));
    kt_assert!(refused(|s| s.queues = 0, ComError::Invalid));
    kt_assert!(refused(
        |s| s.refuse = Some((opcode::GET_FEATURE, feature::DEVICE_ATTRIBUTES, 5)),
        ComError::Invalid
    ));
    // One that can't be reset may still write to memory.
    let model = Model::new(|s| s.stuck = true);
    kt_assert_eq!(adapter(&model, 4).err(), Some(ComError::Timeout));
    kt_assert!(!model.with(|s| s.master));
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_refusals);

/// Frames out and in, several times round the rings, however the transmit
/// queue is laid out.
fn traffic(r: &Rig, pushed: bool) -> Result<(), &'static str> {
    let p = &r.port;
    for i in 0..2600u32 {
        let len = 20 + (i as usize * 7) % 1400;
        let meta = if i % 3 == 0 {
            TxMeta::with_csum(L4CsumKind::Tcp)
        } else {
            TxMeta::plain()
        };
        let mut frame = packet(false, i % 5 == 0, len);
        frame[38] = i as u8;
        r.send((i % 4) as u16, &frame, meta)
            .map_err(|_| "ena: a frame was not taken")?;
        r.drain((i % 4) as usize);
        let [sent] = &r.sent()[..] else {
            return Err("ena: not one frame on the wire");
        };
        let l4 = if i % 5 == 0 { 54 } else { 34 };
        let checksum = l4 + 16..l4 + 18;
        if i % 3 == 0 {
            // The rest is as it was handed over.
            frame[checksum.clone()].copy_from_slice(&sent.bytes[checksum]);
            if !sent.offload.l4_csum || sent.headers.map(|h| h.l3_offset) != Some(14) {
                return Err("ena: the checksum was not asked for");
            }
        }
        if sent.bytes != frame {
            return Err("ena: the frame changed on its way");
        }
    }
    let t = p.dev.queues[1].tx_stats();
    if (t.packets, t.doorbells) != (650, 650) || (t.pushed == 650) != pushed {
        return Err("ena: transmit counters are off");
    }
    if p.dev.queues[1].tx().is_none_or(|t| t.pending()) {
        return Err("ena: a completion is left over");
    }

    for i in 0..2600usize {
        let a = packet(false, false, 200 + i % 900);
        let b = [i as u8; 1000];
        let one: &[&[u8]] = &[&a];
        let two: &[&[u8]] = &[&a, &b, &b];
        let pieces = if i % 4 == 0 { two } else { one };
        if !r.with(|s| s.arrive(1, pieces, if i % 2 == 0 { 0 } else { 2 }, TCP4_GOOD)) {
            return Err("ena: the ring ran out of buffers");
        }
        if r.drain(1) != 1 {
            return Err("ena: a packet was not received");
        }
    }
    let s = p.dev.queues[1].rx_stats();
    if (s.packets, s.csum_good, s.bad_req_id) != (2600, 2600, 0) || p.dev.reset_due().is_some() {
        return Err("ena: receive counters are off");
    }
    Ok(())
}

fn smoke_ena_model_traffic() -> TestResult {
    let r = rig!(Rig::new(|_| {}));
    if let Err(e) = traffic(&r, false) {
        return TestResult::Fail(e);
    }
    // What arrives is what was sent, across buffers.
    let Some(rx) = r.port.dev.queues[2].rx() else {
        return TestResult::Fail("ena: no receive ring");
    };
    let big = [0xA5; RX_BUFFER];
    kt_assert!(r.with(|s| s.arrive(2, &[&big[..4000], b"tail"], 16, TCP4_GOOD)));
    kt_assert!(rx.pending());
    let mut got = crate::ring::Received::default();
    kt_assert_eq!(rx.receive(&*r.model, 8, true, &mut got), Ok(1));
    kt_assert_eq!((got.packets[0].len, got.segments.len()), (4004, 2));
    let s = &got.segments[0];
    kt_assert_eq!((s.offset, s.len), (16, 4000));
    kt_assert_eq!(got.segments[1].buf.as_slice()[..4], *b"tail");
    rx.give_back(&*r.model, &mut got);
    kt_assert!(!rx.pending());
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_traffic);

/// Transmit queues in device memory: small and large entries, with and
/// without a memory for headers and a limit to bursts.
fn smoke_ena_model_device_queues() -> TestResult {
    for (accel, burst) in [(0, 0), (1, 0), (3, 512)] {
        let r = rig!(Rig::new(|s| s.llq = Some(llq(accel, burst))));
        kt_assert_eq!(r.with(|s| s.llq_entry), 128);
        // The stack's own limit to what is under way would ring earlier. The
        // next completion makes this one count.
        let Some(tx) = r.port.dev.queues[0].tx() else {
            return TestResult::Fail("ena: no transmit ring");
        };
        tx.txq().dql().set_limit_min(1 << 20);
        if let Err(e) = traffic(&r, true) {
            return TestResult::Fail(e);
        }
        // A burst of frames, one doorbell, or as few as the limit allows.
        let before = r.port.dev.queues[0].tx_stats().doorbells;
        for i in 0..16 {
            let meta = TxMeta {
                more: i != 15,
                ..TxMeta::plain()
            };
            kt_assert!(r.send(0, &packet(true, false, 300), meta).is_ok());
        }
        kt_assert_eq!(r.sent().len(), 16);
        let rung = r.port.dev.queues[0].tx_stats().doorbells - before;
        kt_assert_eq!(rung, if burst == 0 { 1 } else { 4 });
        r.drain(0);
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_device_queues);

/// A full queue takes no more, wakes when there is room, and a device that
/// never reports its frames is reset.
fn smoke_ena_model_full_queue() -> TestResult {
    let r = rig!(Rig::new(|s| {
        s.depth = 256;
        s.hold = true;
    }));
    let dev = &r.port.dev;
    let frame = packet(true, false, 100);
    let mut taken = 0;
    while taken < 400 {
        match r.send(0, &frame, TxMeta::plain()) {
            Ok(()) => taken += 1,
            Err(TxRefusal::Busy) => break,
            Err(_) => return TestResult::Fail("ena: a frame was dropped"),
        }
    }
    kt_assert!((200..256).contains(&taken));
    let Some(tx) = dev.queues[0].tx() else {
        return TestResult::Fail("ena: no transmit ring");
    };
    kt_assert!(tx.txq().is_stopped());
    kt_assert_eq!(r.stat("queue_0_tx_queue_stop"), Some(1));
    // A frame that is refused comes back, buffer and all.
    let Ok(copy) = tx.copy(&frame).or_else(|_| {
        narf_io::alloc_coherent(2048, narf_lib::id::DomainId::DRIVER_0)
            .map(|b| Frame::new(b, 142))
            .map_err(|_| TxError::NoMemory)
    }) else {
        return TestResult::Fail("ena: no buffer");
    };
    match r.port.try_xmit_requeue(0, copy, TxMeta::plain()) {
        Err((TxRefusal::Busy, Some(f))) => kt_assert_eq!(f.len(), 142),
        _ => return TestResult::Fail("ena: a refused frame was kept"),
    }
    r.with(State::release);
    r.drain(0);
    kt_assert!(!tx.txq().is_stopped());
    kt_assert_eq!(r.stat("queue_0_tx_queue_wakeup"), Some(1));
    kt_assert!(r.send(0, &frame, TxMeta::plain()).is_ok());

    // One late frame is counted; more than the device's threshold are not
    // put up with.
    let now = narf_time::monotonic_ns();
    r.with(|s| s.event(event::KEEP_ALIVE, 0, &[0; 16]));
    dev.management();
    (0..4).for_each(|_| dev.service(now + 5 * SEC + SEC / 2));
    kt_assert_eq!(dev.reset_due(), None);
    for _ in 0..130 {
        kt_assert!(r.send(0, &frame, TxMeta::plain()).is_ok());
    }
    let now = narf_time::monotonic_ns();
    r.with(|s| s.event(event::KEEP_ALIVE, 0, &[0; 16]));
    dev.management();
    (0..4).for_each(|_| dev.service(now + 5 * SEC + SEC / 2));
    kt_assert_eq!(dev.reset_due(), Some(ResetReason::MissTxCompletion));
    kt_assert!(r.stat("queue_0_tx_missed_tx") >= Some(131));
    drop(tx);
    kt_assert!(dev.reset().is_ok());
    kt_assert!(dev.is_up() && dev.reset_due().is_none());
    let resets = r.with(|s| {
        s.hold = false;
        s.sent.clear();
        s.resets.clone()
    });
    // The one that takes it down has the reason, the one that brings it back
    // up needs none.
    let last = resets.last_chunk::<2>().copied();
    kt_assert_eq!(last, Some([ResetReason::MissTxCompletion as u32, 0]));
    if let Err(e) = r.send(0, &frame, TxMeta::plain()) {
        let _ = e;
        return TestResult::Fail("ena: no traffic after a reset");
    }
    kt_assert_eq!(r.sent().len(), 1);
    // The counters go on.
    kt_assert_eq!(r.stat("queue_0_tx_cnt"), Some(taken + 1 + 130 + 1));
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_full_queue);

/// The interrupt's poll loop ends when a reset is due, whatever waits in the
/// rings, and frames that arrived before it are not seen after it.
fn smoke_ena_model_reset_ends_polling() -> TestResult {
    let r = rig!(Rig::new(|_| {}));
    let dev = &r.port.dev;
    let complete = |q: usize| r.port.complete(q, &mut Moderation::default());
    let piece = [7u8; 90];
    let arrive = || r.with(|s| s.arrive(1, &[&piece], 2, 0));
    kt_assert!(!complete(1));
    kt_assert!(arrive() && complete(1));
    kt_assert_eq!(r.drain(1), 1);
    kt_assert!(!complete(1));

    kt_assert!(arrive());
    let unmasked = r.with(|s| s.unmasked.clone());
    dev.request_reset(ResetReason::InvalidRxReqId);
    kt_assert_eq!(r.poll(1), (0, false));
    kt_assert!(!complete(1));
    kt_assert!(r.with(|s| s.unmasked == unmasked));
    kt_assert!(dev.reset().is_ok());
    kt_assert_eq!(r.drain(1), 0);
    kt_assert!(arrive() && complete(1));
    kt_assert_eq!(r.drain(1), 1);

    // Down, there is nothing either.
    kt_assert!(arrive() && dev.close().is_ok());
    kt_assert!(!complete(1));
    kt_assert_eq!(r.poll(1), (0, false));
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_reset_ends_polling);

/// `netif_tx_timeout` after the time that the device hints at.
fn smoke_ena_model_transmit_watchdog() -> TestResult {
    let r = rig!(Rig::new(|s| {
        s.depth = 256;
        s.hold = true;
    }));
    let dev = &r.port.dev;
    r.with(|s| s.event(event::LINK_CHANGE, 0, &[1, 0, 0, 0]));
    dev.management();
    let frame = packet(true, false, 100);
    while r.send(0, &frame, TxMeta::plain()).is_ok() {}
    let now = narf_time::monotonic_ns();
    kt_assert!(!dev.transmit_stuck(now + 4 * SEC));
    kt_assert!(dev.transmit_stuck(now + 6 * SEC));
    let mut hints = [0; 16];
    hw::put16(&mut hints, 10, 2_000);
    r.with(|s| s.event(event::NOTIFICATION, hw::NOTIFY_HINTS, &hints));
    dev.management();
    kt_assert!(dev.transmit_stuck(now + 4 * SEC));
    kt_assert!(!dev.transmit_stuck(now + SEC));
    // A queue without a link is no fault of the device.
    r.with(|s| s.event(event::LINK_CHANGE, 0, &[0; 4]));
    dev.management();
    kt_assert!(!dev.transmit_stuck(now + 6 * SEC));
    // Nor is one that has room.
    r.with(|s| {
        s.event(event::LINK_CHANGE, 0, &[1, 0, 0, 0]);
        s.release();
    });
    dev.management();
    r.drain(0);
    kt_assert!(!dev.transmit_stuck(now + 6 * SEC));
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_transmit_watchdog);

/// Frames of every length get there, from the buffer that fits.
fn smoke_ena_model_copies() -> TestResult {
    let r = rig!(Rig::new(|_| {}));
    let Some(tx) = r.port.dev.queues[0].tx() else {
        return TestResult::Fail("ena: no transmit ring");
    };
    for (len, buffer) in [(14, 4096), (4096, 4096), (4097, 16384), (9014, 16384)] {
        let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let Ok(frame) = tx.copy(&bytes) else {
            return TestResult::Fail("ena: no buffer");
        };
        let (buf, n) = frame.into_parts();
        kt_assert_eq!((buf.len(), n as usize), (buffer, len));
        kt_assert_eq!(&buf.as_slice()[..len], &bytes[..]);
        if len <= 9014 {
            kt_assert!(r.send(0, &bytes, TxMeta::plain()).is_ok());
            kt_assert_eq!(r.sent().pop().map(|s| s.bytes), Some(bytes));
        }
        r.drain(0);
    }
    kt_assert!(tx.copy(&[0; 13]).is_err());
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_copies);

/// What a broken device can say about its queues ends in a reset.
fn smoke_ena_model_bad_completions() -> TestResult {
    let r = rig!(Rig::new(|_| {}));
    let dev = &r.port.dev;
    let whole = 1 << 26 | 1 << 27;
    let recovers = |why| {
        let due = dev.reset_due();
        dev.reset().is_ok() && due == Some(why) && dev.is_up() && {
            r.with(|s| s.arrive(0, &[&[7; 64]], 0, 0)) && r.drain(0) == 1
        }
    };
    // A buffer the driver never posted.
    r.with(|s| {
        s.arrive_raw(
            0,
            RxCompletion {
                status: RxStatus(whole),
                req_id: 5000,
                len: 60,
                ..RxCompletion::default()
            },
        );
    });
    r.poll(0);
    kt_assert!(recovers(ResetReason::InvalidRxReqId));
    // Data past the buffer's end.
    r.with(|s| {
        s.arrive_raw(
            0,
            RxCompletion {
                status: RxStatus(whole),
                req_id: 1,
                len: RX_BUFFER as u16,
                offset: 1,
                ..RxCompletion::default()
            },
        );
    });
    r.poll(0);
    kt_assert!(recovers(ResetReason::RxDescriptorMalformed));
    // A packet of more pieces than the device said there would be. The one
    // before it is received.
    kt_assert!(r.with(|s| s.arrive(0, &[&[1; 60]], 0, 0)));
    kt_assert!(r.with(|s| s.arrive(0, &[&[1; 60][..]; 5], 0, 0)));
    kt_assert_eq!(r.poll(0).0, 1);
    kt_assert_eq!(r.stat("queue_0_rx_bad_desc_num"), Some(1));
    kt_assert!(recovers(ResetReason::TooManyRxDescs));
    // A frame that was never sent, or already is.
    let sq = r.with(|s| s.tx_queues()[0]);
    r.with(|s| s.finish(sq, 9));
    r.poll(0);
    kt_assert_eq!(r.stat("queue_0_tx_bad_req_id"), Some(1));
    kt_assert!(recovers(ResetReason::InvalidTxReqId));
    kt_assert_eq!(r.stat("interface_up"), Some(5));
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_bad_completions);

/// Events, the watch over the device, and its resets.
fn smoke_ena_model_watch() -> TestResult {
    let r = rig!(Rig::new(|_| {}));
    let dev = &r.port.dev;
    let link = |up: u8| r.with(|s| s.event(event::LINK_CHANGE, 0, &[up, 0, 0, 0]));
    kt_assert!(!dev.link_sample().carrier && !dev.com.events_pending());
    link(1);
    kt_assert!(dev.com.events_pending() && dev.management());
    dev.refresh_link();
    let l = dev.link_sample();
    kt_assert_eq!((l.carrier, l.speed_mbps), (true, Some(25_000)));
    kt_assert!(!dev.management());

    // More events than the queue has entries.
    for i in 0..40u8 {
        r.with(|s| {
            let mut d = [0; 16];
            (d[0], d[8]) = (i, 2 * i);
            s.event(event::KEEP_ALIVE, 0, &d);
        });
        dev.management();
    }
    kt_assert_eq!(dev.stats.rx_drops.load(Ordering::Relaxed), 39);
    kt_assert_eq!(dev.stats.tx_drops.load(Ordering::Relaxed), 78);

    // Silence for longer than six seconds.
    let now = narf_time::monotonic_ns();
    dev.service(now + 5 * SEC);
    kt_assert_eq!(dev.reset_due(), None);
    dev.service(now + 7 * SEC);
    kt_assert_eq!(dev.reset_due(), Some(ResetReason::KeepAliveTimeout));
    kt_assert!(dev.reset().is_ok());
    kt_assert_eq!(r.stat("wd_expired"), Some(1));
    // The link is as it was: the device tells of changes only.
    kt_assert!(dev.link_sample().carrier);

    // The device may ask for other timeouts, or none.
    let mut hints = [0; 16];
    hw::put16(&mut hints, 2, hw::HINT_NO_TIMEOUT);
    hw::put16(&mut hints, 8, 20);
    r.with(|s| s.event(event::NOTIFICATION, hw::NOTIFY_HINTS, &hints));
    dev.management();
    dev.service(narf_time::monotonic_ns() + 100 * SEC);
    kt_assert_eq!(dev.reset_due(), None);

    // Commands it does not answer: 20 ms as hinted, then the admin queue is
    // given up, and with it the device's state.
    r.with(|s| s.silent = true);
    let attr = dev.shape().attr;
    kt_assert_eq!(dev.com.link(&attr).err(), Some(ComError::Timeout));
    kt_assert_eq!(dev.com.link(&attr).err(), Some(ComError::Down));
    dev.service(narf_time::monotonic_ns());
    kt_assert_eq!(dev.reset_due(), Some(ResetReason::AdminTimeout));
    // It stays silent through its reset, and is tried again later.
    kt_assert!(dev.reset().is_err());
    kt_assert!(!dev.is_running() && !dev.is_up());
    r.with(|s| s.silent = false);
    (0..10).for_each(|_| dev.service(narf_time::monotonic_ns()));
    kt_assert!(dev.is_running() && dev.is_up());
    kt_assert!(r.send(3, &packet(true, false, 9), TxMeta::plain()).is_ok());
    kt_assert_eq!(r.stat("admin_q_pause"), Some(1));

    // Asleep it is reset and quiet; the interface comes back as it was.
    kt_assert!(dev.suspend().is_ok());
    kt_assert!(r.with(|s| s.sqs.is_empty() && s.resets.last() == Some(&0)));
    kt_assert!(!dev.is_running());
    dev.service(narf_time::monotonic_ns() + 100 * SEC);
    kt_assert!(!dev.is_running());
    kt_assert!(dev.resume().is_ok() && dev.is_up());
    kt_assert_eq!((r.stat("suspend"), r.stat("resume")), (Some(1), Some(1)));
    dev.tx_timeout();
    kt_assert_eq!(dev.reset_due(), Some(ResetReason::OsNetdevWatchdog));
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_watch);

/// A device that refuses something half way is left without queues.
fn smoke_ena_model_queue_failures() -> TestResult {
    let r = rig!(Rig::new(|_| {}));
    let dev = &r.port.dev;
    for op in [opcode::CREATE_CQ, opcode::CREATE_SQ] {
        kt_assert!(dev.close().is_ok());
        r.with(|s| s.refuse = Some((op, 0, hw::STATUS_ILLEGAL)));
        kt_assert_eq!(dev.open(), Err(ComError::Invalid));
        kt_assert!(!dev.is_up() && r.with(|s| s.sqs.is_empty() && s.cqs.is_empty()));
        r.with(|s| s.refuse = None);
        kt_assert!(dev.open().is_ok());
    }
    // One that keeps a queue is reset before its memory is reused.
    r.with(|s| s.refuse = Some((opcode::DESTROY_SQ, 0, hw::STATUS_ILLEGAL)));
    let before = r.with(|s| s.resets.len());
    kt_assert!(dev.close().is_ok());
    let resets = r.with(|s| {
        s.refuse = None;
        s.resets.split_off(before)
    });
    kt_assert_eq!(resets.first(), Some(&(ResetReason::InvalidState as u32)));
    kt_assert!(dev.open().is_ok() && dev.reset_due().is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_queue_failures);

fn rings(rx: u32, tx: u32) -> nic::RingParam {
    nic::RingParam {
        rx_pending: rx,
        tx_pending: tx,
        ..nic::RingParam::default()
    }
}

fn channels(n: u32) -> nic::Channels {
    nic::Channels {
        combined_count: n,
        ..nic::Channels::default()
    }
}

fn smoke_ena_model_ethtool() -> TestResult {
    let r = rig!(Rig::new(|s| s.llq = Some(llq(0, 0))));
    let p = &*r.port;
    let sizes = || {
        p.settings()
            .map(|s| (s.rx_entries, s.tx_entries, s.channels))
    };
    kt_assert_eq!(sizes(), Ok((1024, 1024, 4)));
    // Ring sizes: at least 256, powers of two.
    kt_assert!(p.set_ringparam(rings(700, 100)).is_ok());
    kt_assert_eq!(sizes(), Ok((512, 256, 4)));
    kt_assert!(r.with(|s| s.rx_queues().iter().all(|q| s.posted(*q) == 511)));
    // Longer headers in the device take a reset, and half the entries.
    let push = |on, len| nic::TxPush { on, len, max: 0 };
    kt_assert_eq!(
        p.tx_push().map(|t| (t.on, t.len, t.max)),
        Some((true, 96, 224))
    );
    kt_assert_eq!(
        p.set_ringparam_push(rings(512, 256), push(false, 96)),
        Err(22)
    );
    kt_assert_eq!(
        p.set_ringparam_push(rings(512, 256), push(true, 100)),
        Err(22)
    );
    kt_assert!(p
        .set_ringparam_push(rings(1024, 1024), push(true, 224))
        .is_ok());
    kt_assert_eq!(r.with(|s| s.llq_entry), 256);
    kt_assert_eq!(p.tx_push().map(|t| t.len), Some(224));
    kt_assert_eq!(sizes(), Ok((1024, 512, 4)));
    let frame = packet(true, false, 600);
    kt_assert!(r.send(2, &frame, TxMeta::plain()).is_ok());
    kt_assert_eq!(r.sent().pop().map(|s| s.bytes), Some(frame));

    // Queues, and the table that names them.
    kt_assert_eq!(p.set_channels(channels(0)), Err(22));
    kt_assert_eq!(p.set_channels(channels(5)), Err(22));
    kt_assert!(p.set_channels(channels(3)).is_ok());
    let rx = r.with(|s| s.rx_queues());
    kt_assert_eq!(rx.len(), 3);
    kt_assert!(r.with(|s| (0..128).all(|i| s.table[i] == u32::from(rx[i % 3]))));
    kt_assert_eq!((p.tx_queue_count(), p.tx_queue(3).is_none()), (3, true));

    // How flows are spread.
    let only = [2u32; 128];
    let key = [0x5A; 40];
    let set = |indir, key, hfunc| {
        p.set_rxfh(&nic::RxfhSet {
            indir,
            key,
            hfunc,
            input_xfrm: nic::RXH_XFRM_NO_CHANGE,
        })
    };
    kt_assert!(set(Some(&only), Some(&key), nic::ETH_RSS_HASH_CRC32).is_ok());
    kt_assert!(r.with(|s| s.table == [u32::from(rx[2]); 128] && s.hash == (4, key)));
    kt_assert_eq!(p.rss_hash_function(), nic::ETH_RSS_HASH_CRC32);
    kt_assert_eq!(set(None, None, 2), Err(95));
    kt_assert!(set(None, None, nic::ETH_RSS_HASH_NO_CHANGE).is_ok());
    // UDP by address alone; a field the device can't hash is refused.
    let udp = nic::UDP_V4_FLOW as u8;
    kt_assert_eq!(p.rxfh_fields(udp), Ok(0xF0));
    kt_assert!(p.set_rxfh_fields(udp, 0x30).is_ok());
    kt_assert_eq!(r.with(|s| s.fields[flow::UDP4]), 0xC);
    r.with(|s| s.hash_fields = 0xF);
    kt_assert_eq!(p.set_rxfh_fields(udp, 0xF0), Err(95));
    kt_assert_eq!(p.rxfh_fields(udp), Ok(0x30));
    kt_assert_eq!(p.rxfh_fields(3), Err(95));
    kt_assert_eq!(p.rxfh_fields(0x50), Err(22));
    r.with(|s| s.hash_fields = 0x3F);
    // All of it outlives the queues.
    kt_assert!(p.dev.close().is_ok() && p.dev.open().is_ok());
    let rx = r.with(|s| s.rx_queues());
    kt_assert!(r.with(|s| s.table == [u32::from(rx[2]); 128] && s.hash == (4, key)));
    kt_assert_eq!(r.with(|s| s.fields[flow::UDP4]), 0xC);

    // Delays, in units of two microseconds.
    let c = nic::Coalesce {
        rx_usecs: 65,
        tx_usecs: 9,
        ..nic::Coalesce::default()
    };
    kt_assert!(p.set_coalesce(c).is_ok());
    kt_assert_eq!(p.coalesce().map(|c| (c.rx_usecs, c.tx_usecs)), Ok((64, 8)));
    r.with(|s| s.unmasked.clear());
    p.dev.unmask(0, true);
    kt_assert!(r.with(|s| s.unmasked.values().eq(&[hw::intr_control(32, 4, true)])));
    kt_assert!(p.set_adaptive_rx(true).is_ok() && p.adaptive_rx());

    // What the instance's allowances refused, among the counters, whose
    // names are each there once.
    kt_assert_eq!(r.stat("bw_in_allowance_exceeded"), Some(11));
    kt_assert_eq!(r.stat("linklocal_allowance_exceeded"), Some(55));
    kt_assert!(r.stat("queue_2_rx_xdp_redirect").is_some());
    kt_assert!(r.stat("ena_admin_q_completed_cmd") > Some(30));
    let Ok(stats) = p.statistics() else {
        return TestResult::Fail("ena: no statistics");
    };
    let mut names: Vec<&String> = stats.iter().map(|s| &s.name).collect();
    kt_assert!(names.iter().all(|n| n.len() < 32));
    names.sort();
    names.dedup();
    kt_assert_eq!((names.len(), stats.len()), (stats.len(), 12 + 3 * 34 + 5));

    // The size of a frame, and nothing else, can be changed.
    let config = |mac, mtu| DeviceConfig {
        mac,
        mtu,
        promiscuous: false,
        all_multicast: false,
        addresses: Vec::new(),
    };
    kt_assert!(p.configure(&config(MAC, 9001)).is_ok());
    kt_assert_eq!(r.with(|s| s.mtu), 9001);
    kt_assert_eq!(p.configure(&config(MAC, 100)), Err(22));
    kt_assert_eq!(p.configure(&config(MAC, 9217)), Err(22));
    kt_assert_eq!(p.configure(&config([2; 6], 9001)), Err(95));

    // A device without any of it.
    let bare = rig!(Rig::new(|s| {
        s.features = 1 << feature::MAX_QUEUES_NUM
            | 1 << feature::AENQ_CONFIG
            | 1 << feature::STATELESS_OFFLOAD;
        s.capabilities = 0;
    }));
    let p = &bare.port;
    kt_assert!(!p.rss_supported());
    kt_assert_eq!(p.coalesce(), Err(95));
    kt_assert_eq!(p.rxfh_fields(udp), Err(95));
    kt_assert_eq!(p.link_ksettings().err(), Some(95));
    kt_assert_eq!(p.tx_push(), Some(nic::TxPush::default()));
    kt_assert_eq!(bare.stat("bw_in_allowance_exceeded"), None);
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_ethtool);

/// Does what the first byte of a frame says.
struct Program(AtomicU32);

impl XdpProgram for Program {
    fn name(&self) -> &str {
        "ena-test"
    }
    fn run(&self, _: &str, frame: &mut [u8]) -> (XdpAction, usize) {
        self.0.fetch_add(1, Ordering::Relaxed);
        match frame[0] {
            1 => (XdpAction::Drop, frame.len()),
            2 => {
                frame[0] = 0x22;
                (XdpAction::Tx, frame.len() - 4)
            }
            3 => (XdpAction::Aborted, frame.len()),
            _ => (XdpAction::Pass, frame.len()),
        }
    }
}

/// The port as an interface: traffic through the stack's hooks, a program on
/// its queues, and its removal.
fn smoke_ena_model_interface() -> TestResult {
    let r = rig!(Rig::new(|_| {}));
    let port = &r.port;
    netdev::publish_port(port, String::from("model"));
    let name = port.name();
    r.with(|s| s.event(event::LINK_CHANGE, 0, &[1, 0, 0, 0]));
    port.look_after(true);
    kt_assert!(narf_net::iface::lookup(name).is_some());
    kt_assert_eq!(port.dev.link_sample().speed_mbps, Some(25_000));
    let frame = packet(true, false, 400);
    kt_assert!(narf_net::iface::send_on(name, &frame).is_ok());
    kt_assert_eq!(r.sent().pop().map(|s| s.bytes), Some(frame));

    // Installing a program gives every receive queue a transmit queue.
    let xdp = EnaXdp(TcbArc::downgrade(port));
    let program = Arc::new(Program(AtomicU32::new(0)));
    let info = || XdpProgInfo {
        prog: program.clone(),
        has_frags: false,
        flags: 0,
    };
    kt_assert_eq!(xdp.xdp_xmit(&[], 0), Err(6));
    kt_assert_eq!(xdp.xdp_features() & NETDEV_XDP_ACT_NDO_XMIT, 0);
    // Four queues are all this machine's; two leave room.
    kt_assert_eq!(xdp.xdp_setup(Some(info())), Err(22));
    kt_assert!(port.set_channels(channels(2)).is_ok());
    kt_assert!(xdp.xdp_setup(Some(info())).is_ok());
    kt_assert!(xdp.xdp_features() & NETDEV_XDP_ACT_NDO_XMIT != 0);
    let (tx, rx) = r.with(|s| (s.tx_queues(), s.rx_queues()));
    kt_assert_eq!((tx.len(), rx.len()), (4, 2));
    kt_assert_eq!(port.tx_queue_count(), 2);
    for first in [1, 2, 3, 4] {
        kt_assert!(r.with(|s| s.arrive(1, &[&[first; 80]], 2, 0)));
    }
    kt_assert_eq!(r.drain(1), 4);
    kt_assert_eq!(program.0.load(Ordering::Relaxed), 4);
    let sent = r.sent();
    kt_assert_eq!(sent.len(), 1);
    kt_assert_eq!((sent[0].queue, sent[0].bytes.len()), (tx[3], 76));
    kt_assert_eq!(sent[0].bytes[..2], [0x22, 2]);
    for (what, n) in [("drop", 1), ("tx", 1), ("aborted", 1), ("pass", 1)] {
        let stat = alloc::format!("queue_1_rx_xdp_{what}");
        kt_assert_eq!(r.stat(&stat), Some(n));
    }
    kt_assert_eq!(r.stat("queue_3_xdp_tx_cnt"), Some(1));
    // Frames another interface redirects here.
    let frames = [XdpFrame::linear(&[9; 60]), XdpFrame::linear(&[8; 70])];
    kt_assert_eq!(xdp.xdp_xmit(&frames, XDP_XMIT_FLUSH), Ok(2));
    kt_assert_eq!(xdp.xdp_xmit(&frames, 2), Err(22));
    kt_assert_eq!(r.sent().len(), 2);
    // With a program there are limits to the queues and the frames.
    kt_assert_eq!(port.set_channels(channels(3)), Err(22));
    let mut config = DeviceConfig {
        mac: MAC,
        mtu: xdp::MAX_MTU + 1,
        promiscuous: false,
        all_multicast: false,
        addresses: Vec::new(),
    };
    kt_assert_eq!(port.configure(&config), Err(22));
    config.mtu = xdp::MAX_MTU;
    kt_assert!(port.configure(&config).is_ok());
    kt_assert!(xdp.xdp_setup(None).is_ok());
    kt_assert_eq!(r.with(|s| s.tx_queues().len()), 2);

    // Down and up by the administrator, seen to by the service task.
    let Some(admin) = narf_net::stack::kernel_admin(name) else {
        return TestResult::Fail("ena: the interface has no handle");
    };
    kt_assert!(admin.set_link(true).is_ok());
    port.look_after(false);
    kt_assert!(port.dev.is_up());
    kt_assert!(admin.set_link(false).is_ok());
    port.look_after(false);
    kt_assert!(!port.dev.is_up());
    kt_assert!(narf_net::iface::send_on(name, &[0; 60]).is_err());
    kt_assert!(admin.set_link(true).is_ok());
    port.look_after(false);
    kt_assert!(port.dev.is_up());

    let gone = String::from(name);
    drop(r);
    kt_assert!(narf_net::iface::lookup(&gone).is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/net/ena", smoke_ena_model_interface);
