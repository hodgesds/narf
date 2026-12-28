// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: a scripted SCP-side mailbox peer answers
//! base/performance/clock/voltage conversations in the shared
//! SMT channel when the doorbell rings, so DT discovery,
//! transport execution, discovery-gated provider registration,
//! the performance domains of the CPUs, and consumer
//! clock/regulator operations run end-to-end.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::of_cpu::FdtBuilder;
use narf_firmware::scmi::{
    base_msg, clock_msg, protocol, smt_frame, MessageHeader, ScmiClient, ScmiError, Status,
    SMT_CHANNEL_ERROR, SMT_CHANNEL_FREE, SMT_HEADER_LEN,
};
use narf_firmware::scmi_perf::perf_msg;
use narf_firmware::scmi_voltage::{voltage_msg, VOLTAGE_STATE_ON};
use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

// ── Scripted SCP peer ────────────────────────────────────────────

#[derive(Copy, Clone, PartialEq, Eq)]
enum PeerMode {
    Respond,
    Silent,
    ErrorBit,
}

struct PeerClock {
    rate: u64,
    enabled: bool,
    name: &'static [u8],
}

struct PeerDomain {
    level: i32,
    on: bool,
    /// Discrete levels, or a `{low, high, step}` triplet when
    /// `segmented`.
    levels: Vec<i32>,
    segmented: bool,
    name: &'static [u8],
}

#[derive(Default)]
struct PeerPerformance {
    version: u32,
    power_scale: u32,
    /// Attributes and levels: value, power, latency, frequency, index.
    domains: Vec<([u32; 4], Vec<[u32; 5]>)>,
}

struct PeerInner {
    channel: Vec<u8>,
    protocols: Vec<u8>,
    clocks: Vec<PeerClock>,
    domains: Vec<PeerDomain>,
    performance: PeerPerformance,
    mode: PeerMode,
    rings: u32,
}

struct ScpPeer {
    inner: IrqSafeSpinLock<PeerInner>,
}

impl core::fmt::Debug for ScpPeer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScpPeer").finish_non_exhaustive()
    }
}

impl ScpPeer {
    fn new(protocols: Vec<u8>) -> Arc<Self> {
        let mut channel = alloc::vec![0u8; 256];
        channel[4..8].copy_from_slice(&SMT_CHANNEL_FREE.to_le_bytes());
        Arc::new(Self {
            inner: IrqSafeSpinLock::new(PeerInner {
                channel,
                protocols,
                clocks: alloc::vec![
                    PeerClock {
                        rate: 100_000_000,
                        enabled: false,
                        name: b"uart-clk",
                    },
                    PeerClock {
                        rate: 24_000_000,
                        enabled: true,
                        name: b"ref-clk",
                    },
                ],
                domains: alloc::vec![
                    PeerDomain {
                        level: 900_000,
                        on: false,
                        levels: alloc::vec![700_000, 800_000, 900_000, 1_000_000, 1_100_000],
                        segmented: false,
                        name: b"vdd",
                    },
                    PeerDomain {
                        level: 800_000,
                        on: false,
                        levels: alloc::vec![600_000, 1_200_000, 50_000],
                        segmented: true,
                        name: b"vdd2",
                    },
                ],
                performance: PeerPerformance::default(),
                mode: PeerMode::Respond,
                rings: 0,
            }),
        })
    }

    fn set_mode(&self, mode: PeerMode) {
        self.inner.lock().mode = mode;
    }
}

struct PeerChannel(Arc<ScpPeer>);

impl core::fmt::Debug for PeerChannel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerChannel").finish_non_exhaustive()
    }
}

impl SmtChannel for PeerChannel {
    fn channel_len(&self) -> usize {
        self.0.inner.lock().channel.len()
    }

    fn read(&self, offset: usize, buf: &mut [u8]) {
        let inner = self.0.inner.lock();
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = inner.channel.get(offset + i).copied().unwrap_or(0);
        }
    }

    fn write(&self, offset: usize, buf: &[u8]) {
        let mut inner = self.0.inner.lock();
        for (i, byte) in buf.iter().enumerate() {
            if let Some(slot) = inner.channel.get_mut(offset + i) {
                *slot = *byte;
            }
        }
    }
}

struct PeerDoorbell(Arc<ScpPeer>);

impl core::fmt::Debug for PeerDoorbell {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerDoorbell").finish_non_exhaustive()
    }
}

impl MailboxDoorbell for PeerDoorbell {
    fn ring(&self, _specifier: &[u32]) -> Result<(), ScmiError> {
        let mut inner = self.0.inner.lock();
        inner.rings += 1;
        match inner.mode {
            PeerMode::Silent => Ok(()),
            PeerMode::ErrorBit => {
                inner.channel[4..8].copy_from_slice(&SMT_CHANNEL_ERROR.to_le_bytes());
                Ok(())
            }
            PeerMode::Respond => {
                process(&mut inner);
                Ok(())
            }
        }
    }
}

fn word(buf: &[u8], index: usize) -> u32 {
    let at = index * 4;
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

/// Answer one framed command in the channel, as SCP firmware
/// would: echo the header, write status + payload, set the
/// channel-free bit.
fn process(inner: &mut PeerInner) {
    let len = word(&inner.channel, 5) as usize;
    let msg = Vec::from(&inner.channel[SMT_HEADER_LEN..SMT_HEADER_LEN + len]);
    let header = MessageHeader::unpack(word(&msg, 0)).expect("fixture header");
    let payload: Vec<u32> = (1..len / 4).map(|i| word(&msg, i)).collect();
    let (status, reply_payload) = dispatch(inner, header, &payload);
    let mut reply = Vec::new();
    reply.extend_from_slice(&header.pack().to_le_bytes());
    reply.extend_from_slice(&status.to_le_bytes());
    reply.extend_from_slice(&reply_payload);
    let mut frame = alloc::vec![0u8; inner.channel.len()];
    let used = smt_frame(&reply, false, &mut frame).expect("fixture frame");
    inner.channel[..used].copy_from_slice(&frame[..used]);
    inner.channel[4..8].copy_from_slice(&SMT_CHANNEL_FREE.to_le_bytes());
}

fn words_payload(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn dispatch(inner: &mut PeerInner, header: MessageHeader, payload: &[u32]) -> (i32, Vec<u8>) {
    match (header.protocol_id, header.message_id) {
        (protocol::BASE, base_msg::PROTOCOL_VERSION) => (0, words_payload(&[0x0003_0001])),
        (protocol::BASE, base_msg::PROTOCOL_ATTRIBUTES) => {
            let attrs = inner.protocols.len() as u32 | (1 << 8);
            (0, words_payload(&[attrs]))
        }
        (protocol::BASE, base_msg::DISCOVER_VENDOR) => {
            let mut vendor = [0u8; 16];
            vendor[..11].copy_from_slice(b"Example SCP");
            (0, Vec::from(vendor))
        }
        (protocol::BASE, base_msg::DISCOVER_LIST_PROTOCOLS) => {
            let skip = payload.first().copied().unwrap_or(0) as usize;
            let listed: Vec<u8> = inner.protocols.iter().skip(skip).copied().collect();
            let mut out = words_payload(&[listed.len() as u32]);
            out.extend_from_slice(&listed);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            (0, out)
        }
        (protocol::PERFORMANCE, perf_msg::PROTOCOL_VERSION) => {
            (0, words_payload(&[inner.performance.version]))
        }
        (protocol::PERFORMANCE, perf_msg::PROTOCOL_ATTRIBUTES) => {
            let count = inner.performance.domains.len() as u32;
            (
                0,
                words_payload(&[count | inner.performance.power_scale, 0, 0, 0]),
            )
        }
        (protocol::PERFORMANCE, perf_msg::DOMAIN_ATTRIBUTES) => {
            let Some((attributes, _)) = inner.performance.domains.get(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            let mut out = words_payload(attributes);
            out.extend_from_slice(&[0u8; 16]);
            (0, out)
        }
        (protocol::PERFORMANCE, perf_msg::DESCRIBE_LEVELS) => {
            let Some((_, levels)) = inner.performance.domains.get(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            // Two levels in a reply.
            let index = payload[1] as usize;
            let left = levels.len().saturating_sub(index);
            let page = left.min(2);
            let size = if inner.performance.version >> 16 >= 4 {
                5
            } else {
                3
            };
            let mut words = alloc::vec![page as u32 | ((left - page) as u32) << 16];
            for level in levels.iter().skip(index).take(page) {
                words.extend_from_slice(&level[..size]);
            }
            (0, words_payload(&words))
        }
        (protocol::CLOCK, clock_msg::PROTOCOL_ATTRIBUTES) => {
            (0, words_payload(&[inner.clocks.len() as u32]))
        }
        (protocol::CLOCK, clock_msg::CLOCK_ATTRIBUTES) => {
            let Some(clock) = inner.clocks.get(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            let mut out = words_payload(&[u32::from(clock.enabled)]);
            let mut name = [0u8; 16];
            name[..clock.name.len()].copy_from_slice(clock.name);
            out.extend_from_slice(&name);
            (0, out)
        }
        (protocol::CLOCK, clock_msg::CLOCK_RATE_GET) => {
            let Some(clock) = inner.clocks.get(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            (
                0,
                words_payload(&[clock.rate as u32, (clock.rate >> 32) as u32]),
            )
        }
        (protocol::CLOCK, clock_msg::CLOCK_RATE_SET) => {
            // flags, clock id, rate lo/hi; firmware rounds to
            // the nearest described rate.
            let Some(clock) = inner.clocks.get_mut(payload[1] as usize) else {
                return (-4, Vec::new());
            };
            let want = u64::from(payload[2]) | (u64::from(payload[3]) << 32);
            clock.rate = [24_000_000u64, 100_000_000, 200_000_000]
                .into_iter()
                .min_by_key(|rate| rate.abs_diff(want))
                .unwrap();
            (0, Vec::new())
        }
        (protocol::CLOCK, clock_msg::CLOCK_CONFIG_SET) => {
            let Some(clock) = inner.clocks.get_mut(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            clock.enabled = payload[1] & 1 != 0;
            (0, Vec::new())
        }
        (protocol::CLOCK, clock_msg::CLOCK_DESCRIBE_RATES) => {
            let index = payload[1] as usize;
            let rates = [24_000_000u64, 100_000_000, 200_000_000];
            let page: Vec<u64> = rates.iter().skip(index).copied().collect();
            let flags = page.len() as u32;
            let mut out = words_payload(&[flags]);
            for rate in page {
                out.extend_from_slice(&words_payload(&[rate as u32, (rate >> 32) as u32]));
            }
            (0, out)
        }
        (protocol::VOLTAGE_DOMAIN, voltage_msg::PROTOCOL_ATTRIBUTES) => {
            (0, words_payload(&[inner.domains.len() as u32]))
        }
        (protocol::VOLTAGE_DOMAIN, voltage_msg::DOMAIN_ATTRIBUTES) => {
            let Some(domain) = inner.domains.get(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            let mut out = words_payload(&[1 << 31]);
            let mut name = [0u8; 16];
            name[..domain.name.len()].copy_from_slice(domain.name);
            out.extend_from_slice(&name);
            (0, out)
        }
        (protocol::VOLTAGE_DOMAIN, voltage_msg::DESCRIBE_LEVELS) => {
            let Some(domain) = inner.domains.get(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            let index = payload[1] as usize;
            let page: Vec<i32> = domain.levels.iter().skip(index).copied().collect();
            let mut flags = page.len() as u32;
            if domain.segmented {
                flags |= 1 << 12;
            }
            let mut out = words_payload(&[flags]);
            for level in page {
                out.extend_from_slice(&level.to_le_bytes());
            }
            (0, out)
        }
        (protocol::VOLTAGE_DOMAIN, voltage_msg::CONFIG_SET) => {
            let Some(domain) = inner.domains.get_mut(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            domain.on = payload[1] == VOLTAGE_STATE_ON;
            (0, Vec::new())
        }
        (protocol::VOLTAGE_DOMAIN, voltage_msg::CONFIG_GET) => {
            let Some(domain) = inner.domains.get(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            (
                0,
                words_payload(&[if domain.on { VOLTAGE_STATE_ON } else { 0 }]),
            )
        }
        (protocol::VOLTAGE_DOMAIN, voltage_msg::LEVEL_SET) => {
            let Some(domain) = inner.domains.get_mut(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            domain.level = payload[2] as i32;
            (0, Vec::new())
        }
        (protocol::VOLTAGE_DOMAIN, voltage_msg::LEVEL_GET) => {
            let Some(domain) = inner.domains.get(payload[0] as usize) else {
                return (-4, Vec::new());
            };
            (0, words_payload(&[domain.level as u32]))
        }
        _ => (-1, Vec::new()),
    }
}

// ── DT fixture ───────────────────────────────────────────────────

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// `/firmware/scmi` with mailbox + shmem phandles, a clock
/// protocol node, and two regulator children. `base` offsets
/// every phandle so smokes never collide in the registries;
/// `suffix` makes regulator names unique likewise.
fn scmi_tree(base: u32, suffix: &'static [u8], clock_cells: u32, with_shmem: bool) -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let zero = be(&[0]);
    let mbox_phandle = be(&[base + 1]);
    let shmem_phandle = be(&[base + 2]);
    let clock_phandle = be(&[base + 3]);
    let rail0_phandle = be(&[base + 4]);
    let rail1_phandle = be(&[base + 5]);
    let mboxes = be(&[base + 1, 0]);
    let shmem = be(&[base + 2]);
    let clock_reg = be(&[u32::from(protocol::CLOCK)]);
    let voltage_reg = be(&[u32::from(protocol::VOLTAGE_DOMAIN)]);
    let clock_cells = be(&[clock_cells]);
    let shmem_reg = be(&[0, 0x6000_0000, 0x200]);
    let rail0_reg = be(&[0]);
    let rail1_reg = be(&[1]);
    let min_uv = be(&[700_000]);
    let max_uv = be(&[1_100_000]);
    let mut rail0_name = Vec::from(b"vdd-scmi-".as_slice());
    rail0_name.extend_from_slice(suffix);
    rail0_name.push(0);
    let mut rail1_name = Vec::from(b"vdd2-scmi-".as_slice());
    rail1_name.extend_from_slice(suffix);
    rail1_name.push(0);

    let regulators = [
        TreeNode {
            name: "regulator@0",
            props: &[
                ("reg", &rail0_reg[..]),
                ("phandle", &rail0_phandle[..]),
                ("regulator-name", &rail0_name[..]),
                ("regulator-min-microvolt", &min_uv[..]),
                ("regulator-max-microvolt", &max_uv[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "regulator@1",
            props: &[
                ("reg", &rail1_reg[..]),
                ("phandle", &rail1_phandle[..]),
                ("regulator-name", &rail1_name[..]),
            ],
            children: &[],
        },
    ];
    let voltage_children = [TreeNode {
        name: "regulators",
        props: &[],
        children: &regulators,
    }];
    let protocol_children = [
        TreeNode {
            name: "protocol@14",
            props: &[
                ("reg", &clock_reg[..]),
                ("#clock-cells", &clock_cells[..]),
                ("phandle", &clock_phandle[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "protocol@17",
            props: &[("reg", &voltage_reg[..])],
            children: &voltage_children,
        },
    ];
    let mut scmi_props: Vec<(&str, &[u8])> = alloc::vec![
        ("compatible", b"arm,scmi\0".as_slice()),
        ("mboxes", &mboxes[..]),
        ("#address-cells", &one[..]),
        ("#size-cells", &zero[..]),
    ];
    if with_shmem {
        scmi_props.push(("shmem", &shmem[..]));
    }
    let firmware_children = [TreeNode {
        name: "scmi",
        props: &scmi_props,
        children: &protocol_children,
    }];
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "mailbox@40000000",
                props: &[
                    ("compatible", b"arm,mhu\0".as_slice()),
                    ("#mbox-cells", &one[..]),
                    ("phandle", &mbox_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "scmi-shmem@60000000",
                props: &[
                    ("compatible", b"arm,scmi-shmem\0".as_slice()),
                    ("reg", &shmem_reg[..]),
                    ("phandle", &shmem_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "firmware",
                props: &[],
                children: &firmware_children,
            },
        ],
    )
}

type PeerFactoryResult =
    Result<(Arc<dyn SmtChannel>, Arc<dyn MailboxDoorbell>), narf_bus::ProbeError>;

fn peer_factory(peer: &Arc<ScpPeer>) -> impl Fn(&ChannelDesc) -> PeerFactoryResult {
    let peer = peer.clone();
    move |_desc| {
        Ok((
            Arc::new(PeerChannel(peer.clone())) as Arc<dyn SmtChannel>,
            Arc::new(PeerDoorbell(peer.clone())) as Arc<dyn MailboxDoorbell>,
        ))
    }
}

// ── Smokes ───────────────────────────────────────────────────────

fn smoke_scmi_dt_parse() -> TestResult {
    let blob = scmi_tree(0x5C00, b"parse", 1, true);
    let node = match parse_dt(&blob, "/firmware/scmi") {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("scmi node did not parse"),
    };
    if node.channel.mboxes.controller_phandle != 0x5C01
        || node.channel.mboxes.specifier != [0]
        || node.channel.shmem
            != (Shmem {
                phys: 0x6000_0000,
                size: 0x200,
            })
        || node.clock.as_ref().map(|c| c.phandle) != Some(0x5C03)
        || node.voltage.as_ref().map(|v| v.regulators.len()) != Some(2)
        || node.voltage.as_ref().unwrap().regulators[0].domain_id != 0
        || node.voltage.as_ref().unwrap().regulators[0].min_uv != Some(700_000)
        || node.voltage.as_ref().unwrap().regulators[1].domain_id != 1
    {
        return TestResult::Fail("scmi dt parse mismatch");
    }
    if parse_dt(&scmi_tree(0x5C10, b"parse", 1, false), "/firmware/scmi") != Err(DtError::BadShmem)
    {
        return TestResult::Fail("missing shmem accepted");
    }
    if parse_dt(&scmi_tree(0x5C20, b"parse", 2, true), "/firmware/scmi")
        != Err(DtError::BadClockNode)
    {
        return TestResult::Fail("clock-cells != 1 accepted");
    }
    if parse_dt(&blob, "/firmware/other") != Err(DtError::NotFound) {
        return TestResult::Fail("wrong path parsed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/scmi", smoke_scmi_dt_parse);

fn smoke_scmi_end_to_end() -> TestResult {
    let base = 0x5D00;
    let blob = scmi_tree(base, b"e2e", 1, true);
    let node = match parse_dt(&blob, "/firmware/scmi") {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("parse failed"),
    };
    let peer = ScpPeer::new(alloc::vec![protocol::CLOCK, protocol::VOLTAGE_DOMAIN]);
    let report = match bind(&node, peer_factory(&peer)) {
        Ok(report) => report,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    if (report.base.version_major, report.base.version_minor) != (3, 1)
        || report.base.vendor_str() != b"Example SCP"
        || report.protocols != [protocol::CLOCK, protocol::VOLTAGE_DOMAIN]
        || !report.clock_registered
        || report.regulators_registered != 2
    {
        return TestResult::Fail("bind report mismatch");
    }

    // Clock consumer through the framework registry.
    let clock = match narf_clk::lookup(base + 3, &[0]) {
        Ok(clock) => clock,
        Err(_) => return TestResult::Fail("scmi clock did not resolve"),
    };
    if clock.rate() != Ok(100_000_000) || clock.round_rate(180_000_000) != Ok(200_000_000) {
        return TestResult::Fail("scmi clock rate/round mismatch");
    }
    // Firmware rounds 180 MHz to the 200 MHz described rate;
    // the provider reports the achieved rate.
    if clock.set_rate(180_000_000) != Ok(200_000_000) || clock.rate() != Ok(200_000_000) {
        return TestResult::Fail("scmi clock set_rate mismatch");
    }
    if clock.prepare_enable().is_err() || !peer.inner.lock().clocks[0].enabled {
        return TestResult::Fail("scmi clock enable did not reach firmware");
    }
    clock.disable_unprepare();
    if peer.inner.lock().clocks[0].enabled {
        return TestResult::Fail("scmi clock disable did not reach firmware");
    }
    if narf_clk::lookup(base + 3, &[9]).map(|c| c.rate())
        != Ok(Err(narf_clk::ClockError::InvalidSpecifier))
    {
        return TestResult::Fail("out-of-range clock id accepted");
    }
    narf_clk::unregister_provider(base + 3);

    // Regulator consumers: discrete and segmented domains.
    let rail = match narf_regulator::lookup(base + 4) {
        Ok(rail) => rail,
        Err(_) => return TestResult::Fail("scmi regulator did not resolve"),
    };
    if rail.constraints().min_uv != 700_000 || rail.constraints().max_uv != 1_100_000 {
        return TestResult::Fail("scmi regulator constraints mismatch");
    }
    if rail.enable().is_err() || !peer.inner.lock().domains[0].on || !rail.is_enabled() {
        return TestResult::Fail("scmi regulator enable did not reach firmware");
    }
    // Lowest discrete level inside the window wins.
    if rail.set_voltage_uv(850_000, 950_000) != Ok(900_000)
        || peer.inner.lock().domains[0].level != 900_000
        || rail.voltage_uv() != 900_000
    {
        return TestResult::Fail("scmi regulator set_voltage mismatch");
    }
    if rail.disable().is_err() || peer.inner.lock().domains[0].on {
        return TestResult::Fail("scmi regulator disable did not reach firmware");
    }
    let rail2 = match narf_regulator::lookup(base + 5) {
        Ok(rail) => rail,
        Err(_) => return TestResult::Fail("segmented scmi regulator did not resolve"),
    };
    if rail2.set_voltage_uv(825_000, 900_000) != Ok(850_000)
        || peer.inner.lock().domains[1].level != 850_000
    {
        return TestResult::Fail("segmented scmi regulator set_voltage mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/scmi", smoke_scmi_end_to_end);

fn smoke_scmi_discovery_gates_registration() -> TestResult {
    // Firmware offers clocks only: the DT regulator children
    // must not register, and their consumers defer.
    let base = 0x5E00;
    let blob = scmi_tree(base, b"gate", 1, true);
    let node = match parse_dt(&blob, "/firmware/scmi") {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("parse failed"),
    };
    let peer = ScpPeer::new(alloc::vec![protocol::CLOCK]);
    let report = match bind(&node, peer_factory(&peer)) {
        Ok(report) => report,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    if !report.clock_registered || report.regulators_registered != 0 {
        return TestResult::Fail("unoffered voltage protocol registered");
    }
    if narf_regulator::lookup(base + 4).err() != Some(narf_regulator::RegulatorError::Deferred) {
        return TestResult::Fail("unoffered regulator resolved");
    }
    narf_clk::unregister_provider(base + 3);

    // Firmware offers neither: nothing registers.
    let base = 0x5F00;
    let blob = scmi_tree(base, b"none", 1, true);
    let node = match parse_dt(&blob, "/firmware/scmi") {
        Ok(node) => node,
        Err(_) => return TestResult::Fail("parse failed"),
    };
    let peer = ScpPeer::new(Vec::new());
    let report = match bind(&node, peer_factory(&peer)) {
        Ok(report) => report,
        Err(_) => return TestResult::Fail("bind failed"),
    };
    if report.clock_registered || report.regulators_registered != 0 {
        return TestResult::Fail("providers registered with no protocols offered");
    }
    if narf_clk::lookup(base + 3, &[0]).err() != Some(narf_clk::ClockError::Deferred) {
        return TestResult::Fail("unoffered clock resolved");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/scmi",
    smoke_scmi_discovery_gates_registration
);

fn smoke_scmi_transport_timeout_and_error() -> TestResult {
    let peer = ScpPeer::new(alloc::vec![protocol::CLOCK]);
    peer.set_mode(PeerMode::Silent);
    let transport = SmtMailboxTransport::new(
        Arc::new(PeerChannel(peer.clone())),
        Arc::new(PeerDoorbell(peer.clone())),
        alloc::vec![0],
    )
    .with_poll_budget(1_000);
    let mut client = ScmiClient::new(transport);
    if client.discover_base() != Err(ScmiError::Transport) {
        return TestResult::Fail("silent SCP did not time out as transport error");
    }

    peer.set_mode(PeerMode::ErrorBit);
    let transport = SmtMailboxTransport::new(
        Arc::new(PeerChannel(peer.clone())),
        Arc::new(PeerDoorbell(peer.clone())),
        alloc::vec![0],
    )
    .with_poll_budget(1_000);
    let mut client = ScmiClient::new(transport);
    if client.discover_base() != Err(ScmiError::Transport) {
        return TestResult::Fail("channel error bit not surfaced");
    }

    // A status refusal from firmware is a Status error, not
    // a transport failure: ask the clock protocol of a peer
    // that does not offer it through a raw transact.
    peer.set_mode(PeerMode::Respond);
    let transport = SmtMailboxTransport::new(
        Arc::new(PeerChannel(peer.clone())),
        Arc::new(PeerDoorbell(peer.clone())),
        alloc::vec![0],
    );
    let mut client = ScmiClient::new(transport);
    let mut reply = [0u8; 64];
    if client.transact(protocol::SENSOR, 0x3, &[0], &mut reply)
        != Err(ScmiError::Status(Status::NotSupported))
    {
        return TestResult::Fail("firmware refusal not surfaced as status");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/scmi",
    smoke_scmi_transport_timeout_and_error
);

// ── Performance domains of the CPUs ──────────────────────────────

const PERFORMANCE: u32 = 0x30;
const OTHER: u32 = 0x31;
const TABLE: u32 = 0x32;

/// A tree whose performance node is also a clock and a power domain provider.
/// `cpus` writes the properties of the CPUs, which have the affinities from 0.
fn performance_tree(cpus: &[&dyn Fn(&mut FdtBuilder)]) -> Vec<u8> {
    let mut b = FdtBuilder::new();
    b.cells("#address-cells", &[2]).cells("#size-cells", &[1]);
    b.begin("mailbox@40000000");
    b.cells("#mbox-cells", &[1]).cells("phandle", &[1]);
    b.end();
    b.begin("scmi-shmem@60000000");
    b.cells("reg", &[0, 0x6000_0000, 0x200])
        .cells("phandle", &[2]);
    b.end();
    b.begin("other");
    b.cells("#clock-cells", &[1])
        .cells("#power-domain-cells", &[2]);
    b.cells("phandle", &[OTHER]);
    b.end();
    b.begin("opp-table");
    b.prop("opp-shared", &[]).cells("phandle", &[TABLE]);
    b.end();
    b.begin("firmware").begin("scmi");
    b.string("compatible", "arm,scmi");
    b.cells("mboxes", &[1, 0]).cells("shmem", &[2]);
    b.cells("#address-cells", &[1]).cells("#size-cells", &[0]);
    b.begin("protocol@13");
    b.cells("reg", &[u32::from(protocol::PERFORMANCE)]);
    b.cells("#clock-cells", &[1])
        .cells("#power-domain-cells", &[1]);
    b.cells("phandle", &[PERFORMANCE]);
    b.end().end().end();
    b.begin("cpus");
    b.cells("#address-cells", &[1]).cells("#size-cells", &[0]);
    for (at, properties) in cpus.iter().enumerate() {
        b.begin(&alloc::format!("cpu@{at}"));
        b.string("device_type", "cpu").cells("reg", &[at as u32]);
        properties(&mut b);
        b.end();
    }
    b.end();
    b.finish()
}

/// For every model its first CPU, its CPUs, and the frequency (kHz) and power
/// of its levels.
type Models = Vec<(u32, u64, Vec<(u32, u32)>)>;

/// What firmware with `performance` says of the CPUs of `blob`.
fn models(
    blob: &[u8],
    performance: PeerPerformance,
) -> Result<(narf_power::cpufreq_scmi_admission::ScmiPowerScale, Models), &'static str> {
    let node = parse_dt(blob, "/firmware/scmi").map_err(|_| "the tree is not parsed")?;
    let peer = ScpPeer::new(alloc::vec![protocol::PERFORMANCE]);
    peer.inner.lock().performance = performance;
    let report = bind(&node, peer_factory(&peer)).map_err(|_| "the node is not bound")?;
    let (Some(found), Some(node)) = (&report.performance, &node.performance) else {
        return Err("no performance domains are found");
    };
    let models = perf::cpu_domains(found, node, &Some::<u32>)
        .iter()
        .map(|domain| {
            let levels = domain.policy.levels();
            (
                domain.cpu,
                domain.cpus.low_u64(),
                levels.map(|level| (level.freq_khz, level.power)).collect(),
            )
        })
        .collect();
    Ok((found.power_scale, models))
}

/// `scmi_cpu_domain_id`, `scmi_get_sharing_cpus`,
/// `scmi_perf_describe_levels_get` and `mult_factor`.
fn smoke_scmi_performance_domains_of_cpus() -> TestResult {
    use narf_power::cpufreq_scmi_admission::ScmiPowerScale;
    let by_clock = |b: &mut FdtBuilder| {
        b.cells("clocks", &[PERFORMANCE, 0]);
    };
    let by_power_domain = |b: &mut FdtBuilder| {
        b.cells("clocks", &[OTHER, 0]);
        b.cells("power-domains", &[OTHER, 7, 7, PERFORMANCE, 1]);
        b.prop("power-domain-names", b"psci\0perf\0");
    };
    // Its clock is not the firmware's.
    let elsewhere = |b: &mut FdtBuilder| {
        b.cells("clocks", &[OTHER, 1]);
    };
    let blob = performance_tree(&[&by_clock, &by_power_domain, &elsewhere, &by_clock]);
    let performance = PeerPerformance {
        version: 0x3_0000,
        power_scale: 1 << 16,
        domains: alloc::vec![
            // A step of the level is a MHz.
            (
                [0, 0, 1_000_000, 1000],
                alloc::vec![
                    [500, 100, 5, 0, 0],
                    [250, 40, 5, 0, 0],
                    // The firmware repeats itself.
                    [500, 999, 5, 0, 0],
                    [1000, 400, 5, 0, 0],
                ],
            ),
            // It does not say what a level is: kHz.
            (
                [0, 0, 0, 0],
                alloc::vec![[600_000, 7, 5, 0, 0], [1_200_000, 21, 5, 0, 0]],
            ),
        ],
    };
    let expected = [
        (
            0,
            0b1001,
            alloc::vec![(250_000, 40), (500_000, 100), (1_000_000, 400)],
        ),
        (1, 0b0010, alloc::vec![(600_000, 7), (1_200_000, 21)]),
    ];
    match models(&blob, performance) {
        Ok((ScmiPowerScale::MilliWatts, models)) if models == expected => TestResult::Pass,
        Ok(_) => TestResult::Fail("the domains of the CPUs are not Linux's"),
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/platform/scmi",
    smoke_scmi_performance_domains_of_cpus
);

/// `scmi_cpufreq_init` where the firmware has a domain for each CPU and the
/// devicetree says that they share their levels, with the levels of version 4.
fn smoke_scmi_performance_domains_share_levels() -> TestResult {
    use narf_power::cpufreq_scmi_admission::ScmiPowerScale;
    let shared = |domain: u32| {
        move |b: &mut FdtBuilder| {
            b.cells("clocks", &[PERFORMANCE, domain]);
            b.cells("operating-points-v2", &[TABLE]);
        }
    };
    let (first, second) = (shared(0), shared(1));
    // The firmware has no such domain.
    let unknown = |b: &mut FdtBuilder| {
        b.cells("clocks", &[PERFORMANCE, 2]);
    };
    let blob = performance_tree(&[&first, &second, &unknown]);
    // The level is not a frequency here, whatever the sustained one says.
    let domain = (
        [1 << 25, 0, 2_000_000, 20],
        alloc::vec![[10, 3000, 5, 900_000, 0], [20, 8000, 5, 2_000_000, 1]],
    );
    let performance = PeerPerformance {
        version: 0x4_0000,
        power_scale: 1 << 17,
        domains: alloc::vec![domain.clone(), domain],
    };
    let expected = [(0, 0b011, alloc::vec![(900_000, 3000), (2_000_000, 8000)])];
    match models(&blob, performance) {
        Ok((ScmiPowerScale::MicroWatts, models)) if models == expected => TestResult::Pass,
        Ok(_) => TestResult::Fail("CPUs that share their levels do not share a model"),
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "drivers/platform/scmi",
    smoke_scmi_performance_domains_share_levels
);
