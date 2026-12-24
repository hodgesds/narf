// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/broadcom/brcm80211/. See LICENSES.md.

use super::super::{Function, Transport};
use super::*;
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};

#[derive(Default)]
struct Bus {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    auto_reply: bool,
    fail_write: bool,
    busy: bool,
    header_only: bool,
    firmware_error: Option<u32>,
    /// Reply with BCDC_DCMD_IF bits cleared (no ifidx echo).
    zero_ifidx: bool,
    /// Exact successful response bytes; None keeps the original scalar.
    response_bytes: Option<Vec<u8>>,
    /// Declared native BCDC length, for whole-response extent faults.
    response_length: Option<u32>,
}
impl Transport for Bus {
    fn read32(&mut self, _: Function, _: u32) -> Result<u32, TransportError> {
        Ok(0)
    }
    fn write32(&mut self, _: Function, _: u32, _: u32) -> Result<(), TransportError> {
        Ok(())
    }
    fn read_burst(&mut self, _: Function, _: u32, _: &mut [u8]) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }
    fn write_burst(&mut self, _: Function, _: u32, _: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::NotReady)
    }
}
impl PacketTransport for Bus {
    fn receive_packet(&mut self, out: &mut [u8]) -> Result<usize, TransportError> {
        let Some(packet) = self.rx.pop_front() else {
            return Ok(0);
        };
        out[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }
    fn transmit_packet(&mut self, packet: &[u8]) -> Result<(), TransportError> {
        if self.busy {
            return Err(TransportError::Busy);
        }
        if self.fail_write {
            return Err(TransportError::Timeout);
        }
        self.tx.push(packet.to_vec());
        if self.auto_reply {
            let request = BcdcHeader::decode(&packet[12..]).unwrap();
            // A stale ERROR reply must not terminate the matching waiter.
            let mut stale = request;
            stale.flags ^= 1 << 16;
            stale.flags |= bcdc_flag::ERROR;
            stale.status = 9;
            stale.len = 0;
            self.rx
                .push_back(frame(1, CHANNEL_CONTROL, 8, &stale.encode()));
            // Events/data interleaved before a reply must stay in their queues.
            let mut data = vec![0x20, 0, 0, 0];
            data.extend_from_slice(&ethernet());
            self.rx.push_back(frame(2, CHANNEL_DATA, 8, &data));
            let mut reply = request;
            if self.zero_ifidx {
                reply.flags &= !bcdc_flag::IF_MASK;
            }
            let response = self.response_bytes.as_deref().unwrap_or(&[1, 2, 3, 4]);
            if !self.header_only {
                reply.len = self.response_length.unwrap_or(response.len() as u32);
            }
            if let Some(error) = self.firmware_error {
                reply.flags |= bcdc_flag::ERROR;
                reply.status = error;
            }
            let mut body = reply.encode().to_vec();
            if !self.header_only {
                body.extend_from_slice(response);
            }
            self.rx.push_back(frame(3, CHANNEL_CONTROL, 8, &body));
        }
        Ok(())
    }
}

fn frame(sequence: u8, channel: u8, maximum: u8, payload: &[u8]) -> Vec<u8> {
    let length = 12 + payload.len();
    let mut out = HwHeader {
        length: length as u16,
    }
    .encode()
    .to_vec();
    out.extend_from_slice(
        &SwHeader {
            seq: sequence,
            channel,
            flags: 0,
            next_len_16: 0,
            data_offset: 12,
            fc_mask: 0,
            max_seq: maximum,
        }
        .encode(),
    );
    out.extend_from_slice(payload);
    out
}

fn ethernet() -> Vec<u8> {
    vec![2, 1, 2, 3, 4, 5, 2, 6, 7, 8, 9, 10, 8, 0, 11, 12]
}

fn ready<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

fn smoke_cyw_f2_control_correlates_and_demultiplexes() -> TestResult {
    let mut bus = Bus {
        auto_reply: true,
        ..Bus::default()
    };
    bus.rx.push_back(frame(0, CHANNEL_CONTROL, 8, &[]));
    let mut runtime = Runtime::new(bus);
    if ready(runtime.command(ioctl::Direction::Get, 1, &[0; 4], 4)) != Some(Ok(vec![1, 2, 3, 4]))
        || runtime.pop_data() != Some(ethernet())
        || runtime.transport.as_mut().unwrap().tx.len() != 1
        || runtime.tx_sequence != 1
        || runtime.pending.is_some()
        || runtime.is_failed()
    {
        return TestResult::Fail("F2 IOCTL credit/correlation/data dispatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_control_correlates_and_demultiplexes
);

/// Polls that nothing takes frames from, as in an IOCTL wait: the queue keeps
/// the data it has, drops the later data and still takes EAPOL.
fn smoke_cyw_f2_full_packet_queue_keeps_eapol() -> TestResult {
    let packet = |tag: usize, ethertype: [u8; 2]| {
        let mut bytes = ethernet();
        bytes[12..14].copy_from_slice(&ethertype);
        bytes[14] = tag as u8;
        bytes
    };
    let eapol = packet(0, [0x88, 0x8e]);
    let mut runtime = Runtime::new(Bus::default());
    if runtime.vif_open(1).is_err() {
        return TestResult::Fail("secondary ifidx not opened");
    }
    for (if_idx, depth) in [
        (0, vif_demux::DATA_QUEUE_DEPTH),
        (1, vif_demux::QUEUE_DEPTH),
    ] {
        let mut frames: Vec<_> = (0..depth + 4).map(|tag| packet(tag, [8, 0])).collect();
        frames.push(eapol.clone());
        for (sequence, bytes) in frames.iter().enumerate() {
            let mut payload = vec![0x20, 0, if_idx, 0];
            payload.extend_from_slice(bytes);
            let wire = frame(sequence as u8, CHANNEL_DATA, 8, &payload);
            runtime.transport.as_mut().unwrap().rx.push_back(wire);
            if runtime.poll() != Ok(1) {
                return TestResult::Fail("a full packet queue failed the transport");
            }
        }
        let held: Vec<_> = core::iter::from_fn(|| match if_idx {
            0 => runtime.pop_data(),
            _ => runtime.pop_vif_data(if_idx),
        })
        .collect();
        if held.len() != depth + 1 || held[..depth] != frames[..depth] || held[depth] != eapol {
            return TestResult::Fail("a full packet queue lost EAPOL or a frame it had");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_full_packet_queue_keeps_eapol
);

fn smoke_cyw_f2_get_query_zero_fills_linux_wire_extent() -> TestResult {
    // Logical output lengths may exceed the 1502-byte transmit prefix.
    // Exact fixtures also cover a query input longer than its output value.
    for (command, input, maximum, logical, wire) in [
        (1, &[][..], 4usize, 4usize, 4usize),
        (217, &[64, 0, 0, 0][..], 260, 260, 260),
        (262, &b"country\0"[..], 4, 8, 8),
        (262, &b"dump\0"[..], 8192, 8192, 1502),
    ] {
        let mut runtime = Runtime::new(Bus {
            auto_reply: true,
            ..Bus::default()
        });
        runtime.tx_max = 8;
        if ready(runtime.command(ioctl::Direction::Get, command, input, maximum))
            != Some(Ok(vec![1, 2, 3, 4]))
        {
            return TestResult::Fail("query wire fixture did not complete");
        }
        let bytes = &runtime.transport.as_mut().unwrap().tx[0];
        let length = HwHeader::decode(bytes).unwrap().length as usize;
        let header = BcdcHeader::decode(&bytes[12..]).unwrap();
        if header.cmd != command
            || header.len != logical as u32
            || header.is_set()
            || length != 28 + wire
            || bytes.len() != length.next_multiple_of(4)
            || bytes[28..28 + input.len()] != *input
            || bytes[28 + input.len()..].iter().any(|&byte| byte != 0)
        {
            return TestResult::Fail(
                "GET advertised length, query prefix, or zero-filled wire extent wrong",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_get_query_zero_fills_linux_wire_extent
);

fn smoke_cyw_f2_header_only_set_and_error_use_status() -> TestResult {
    let unsupported = (-23i32) as u32;
    for (direction, command, input, maximum, error, expected) in [
        (
            ioctl::Direction::Set,
            0x77,
            &[9; 12][..],
            1502,
            None,
            Ok(Vec::new()),
        ),
        (
            ioctl::Direction::Get,
            262,
            &b"sup_wpa\0"[..],
            4,
            Some(unsupported),
            Err(Error::Firmware(unsupported)),
        ),
    ] {
        let mut runtime = Runtime::new(Bus {
            auto_reply: true,
            header_only: true,
            firmware_error: error,
            ..Bus::default()
        });
        runtime.tx_max = 8;
        if ready(runtime.command(direction, command, input, maximum)) != Some(expected)
            || runtime.is_failed()
            || runtime.pending.is_some()
        {
            return TestResult::Fail(
                "header-only SET/error incorrectly required a reply information buffer",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_header_only_set_and_error_use_status
);

fn smoke_cyw_f2_credit_wrap_and_priority_flow_control() -> TestResult {
    let mut runtime = Runtime::new(Bus::default());
    if runtime.send_data(&ethernet(), 0) != Err(Error::Busy) {
        return TestResult::Fail("TX used ungranted initial credit");
    }
    runtime.tx_sequence = 254;
    runtime
        .transport
        .as_mut()
        .unwrap()
        .rx
        .push_back(frame(0, CHANNEL_CONTROL, 3, &[]));
    if runtime.poll() != Ok(1) {
        return TestResult::Fail("credit wrap update");
    }
    runtime.flow_control = 1 << 5;
    if runtime.send_data(&ethernet(), 5) != Err(Error::Busy) {
        return TestResult::Fail("TX ignored per-priority stop");
    }
    // fc_mask bits are brcmf_map_prio_to_prec precedences: 802.1D BE(0)
    // is precedence2 by default, and an ACM-demoted VO(6) shares it.
    runtime.flow_control = 1 << 2;
    runtime.set_ac_priority([1, 0, 0, 1, 3, 3, 1, 1]);
    if runtime.send_data(&ethernet(), 0) != Err(Error::Busy)
        || runtime.send_data(&ethernet(), 6) != Err(Error::Busy)
        || !runtime.transport.as_mut().unwrap().tx.is_empty()
    {
        return TestResult::Fail("TX ignored the precedence-mapped flow stop");
    }
    runtime.set_ac_priority(crate::cyw43439::station::wmm::DEFAULT_AC_PRIORITY);
    runtime.flow_control = 0;
    for expected in [255, 0, 1] {
        if runtime.send_data(&ethernet(), 0).is_err() || runtime.tx_sequence != expected {
            return TestResult::Fail("TX credit sequence wrap");
        }
    }
    if runtime.send_data(&ethernet(), 0) != Err(Error::Busy)
        || runtime.transport.as_mut().unwrap().tx.len() != 3
        || runtime.transport.as_mut().unwrap().tx[0][4] != 254
        || runtime.transport.as_mut().unwrap().tx[0][12..16] != [0x20, 0, 0, 0]
    {
        return TestResult::Fail("data consumed reserved control credit or invalid BDC header");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_credit_wrap_and_priority_flow_control
);

fn smoke_cyw_f2_global_busy_preserves_credit_and_rx() -> TestResult {
    let mut runtime = Runtime::new(Bus {
        busy: true,
        ..Bus::default()
    });
    runtime.tx_max = 8;
    runtime
        .transport
        .as_mut()
        .unwrap()
        .rx
        .push_back(frame(0, CHANNEL_CONTROL, 8, &[]));
    if runtime.send_data(&ethernet(), 0) != Err(Error::Busy)
        || runtime.tx_sequence != 0
        || runtime.is_failed()
        || runtime.poll() != Ok(1)
        || !runtime.transport.as_mut().unwrap().tx.is_empty()
    {
        return TestResult::Fail("global FIFO stop consumed sequence/credit or blocked RX");
    }
    runtime.transport.as_mut().unwrap().busy = false;
    if runtime.send_data(&ethernet(), 0).is_err() || runtime.tx_sequence != 1 {
        return TestResult::Fail("unblocked FIFO did not resume retained credit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_global_busy_preserves_credit_and_rx
);

fn smoke_cyw_f2_cancel_and_bus_error_fail_session() -> TestResult {
    let mut runtime = Runtime::new(Bus::default());
    // The waiter drives RX and yields on the timer while awaiting a window.
    if ready(runtime.command(ioctl::Direction::Set, 2, &[], 0)).is_some()
        || !runtime.is_failed()
        || ready(runtime.command(ioctl::Direction::Get, 1, &[], 4)) != Some(Err(Error::Failed))
        || !runtime.transport.as_mut().unwrap().tx.is_empty()
    {
        return TestResult::Fail("cancelled control request could be replayed");
    }
    let mut runtime = Runtime::new(Bus {
        fail_write: true,
        ..Bus::default()
    });
    runtime.tx_max = 8;
    if runtime.send_data(&ethernet(), 0) != Err(Error::Transport(TransportError::Timeout))
        || !runtime.is_failed()
        || runtime.tx_sequence != 0
    {
        return TestResult::Fail("ambiguous failed write advanced sequence or stayed usable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_cancel_and_bus_error_fail_session
);

fn event_body() -> Vec<u8> {
    // Literal Linux brcmf_event envelope: Ethernet + vendor-long + v2 event.
    let mut bytes = vec![0; 4 + events::EVENT_ENVELOPE_LEN];
    bytes[..4].copy_from_slice(&[0x20, 0, 0, 0]);
    let e = &mut bytes[4..];
    e[12..14].copy_from_slice(&[0x88, 0x6c]);
    e[14..16].copy_from_slice(&[0x80, 1]);
    e[19..22].copy_from_slice(&[0, 0x10, 0x18]);
    e[22..24].copy_from_slice(&[0, 1]);
    e[24..26].copy_from_slice(&[0, 2]);
    e[28..32].copy_from_slice(&16u32.to_be_bytes());
    bytes
}

fn smoke_cyw_f2_bounded_events_and_bad_packets() -> TestResult {
    let event = event_body();
    let mut runtime = Runtime::new(Bus::default());
    for seq in 0..17 {
        runtime
            .transport
            .as_mut()
            .unwrap()
            .rx
            .push_back(frame(seq, CHANNEL_EVENT, 8, &event));
    }
    if runtime.poll() != Ok(16)
        || runtime.events.len() != 16
        || runtime.transport.as_mut().unwrap().rx.len() != 1
    {
        return TestResult::Fail("F2 worker exceeded RX budget");
    }
    if runtime.poll() != Ok(1) || runtime.pop_event().map(|e| e.header.event_type) != Some(16) {
        return TestResult::Fail("Linux event was not dispatched");
    }
    // Repeated sequence does not dispatch the last event twice.
    runtime
        .transport
        .as_mut()
        .unwrap()
        .rx
        .push_back(frame(16, CHANNEL_EVENT, 8, &event));
    if runtime.poll() != Ok(1) || runtime.events.len() != 16 {
        return TestResult::Fail("duplicate event dispatched twice");
    }
    for mut bad in [
        frame(0, CHANNEL_DATA, 8, &[0x20; 3]),
        frame(0, CHANNEL_DATA, 8, &[0x10; 20]),
        frame(0, CHANNEL_GLOM, 8, &[0; 20]),
    ] {
        let mut runtime = Runtime::new(Bus::default());
        runtime
            .transport
            .as_mut()
            .unwrap()
            .rx
            .push_back(bad.clone());
        if runtime.poll().is_ok() || !runtime.is_failed() {
            return TestResult::Fail("unsupported or malformed packet admitted");
        }
        bad[2] ^= 1;
        let mut runtime = Runtime::new(Bus::default());
        runtime.transport.as_mut().unwrap().rx.push_back(bad);
        if runtime.poll() != Err(Error::Malformed) {
            return TestResult::Fail("bad checksum accepted");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_bounded_events_and_bad_packets
);

/// The packet inside a well-formed BDC header is its sender's choice and
/// never ends the session. As from Linux `brcmf_netif_rx`, any type and length
/// is delivered; only a packet without a whole header, one past the receive
/// buffer and the firmware's 802.11f notice are dropped.
fn smoke_cyw_f2_packet_content_never_ends_the_session() -> TestResult {
    let mut runtime = Runtime::new(Bus::default());
    let good = ethernet();
    // An 802.3 length frame: a bridge's spanning-tree packet over LLC.
    let mut bridge = vec![1, 0x80, 0xc2, 0, 0, 0, 2, 6, 7, 8, 9, 10, 0, 0x26];
    bridge.extend_from_slice(&[0x42; 0x26]);
    // A full-size packet that kept its 802.1Q tag.
    let mut tagged = good[..12].to_vec();
    tagged.extend_from_slice(&[0x81, 0, 0, 5, 8, 0]);
    tagged.resize(1518, 0xa5);
    // The firmware's own event EtherType as an ordinary packet.
    let mut event = good.clone();
    event[12..14].copy_from_slice(&[0x88, 0x6c]);
    let mut iapp = vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 6, 7, 8, 9, 10, 0, 6];
    iapp.extend_from_slice(&[0, 1, 0xaf, 0x81, 1, 0]);
    let mut oversize = good.clone();
    oversize.resize(vif_demux::RX_FRAME_MAX, 0);
    let delivered = [bridge.clone(), tagged.clone(), event.clone(), good.clone()];
    let packets = [
        bridge,
        tagged,
        event,
        good[..13].to_vec(),
        iapp,
        oversize,
        good,
    ];
    for (sequence, packet) in packets.iter().enumerate() {
        let mut data = vec![0x20, 0, 0, 0];
        data.extend_from_slice(packet);
        runtime.transport.as_mut().unwrap().rx.push_back(frame(
            sequence as u8,
            CHANNEL_DATA,
            8,
            &data,
        ));
    }
    if runtime.poll() != Ok(packets.len()) || runtime.is_failed() {
        return TestResult::Fail("packet content ended a healthy session");
    }
    let received: Vec<_> = core::iter::from_fn(|| runtime.pop_data()).collect();
    if received != delivered {
        return TestResult::Fail("a packet was lost for its content, or a refused one delivered");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_packet_content_never_ends_the_session
);

fn vif_event_body(event_type: u32, if_idx: u8, bsscfg_idx: u8) -> Vec<u8> {
    let mut bytes = event_body();
    let e = &mut bytes[4..];
    e[28..32].copy_from_slice(&event_type.to_be_bytes());
    e[70] = if_idx;
    e[71] = bsscfg_idx;
    bytes
}

/// Linux `bcdc.c` `BCDC_GET_IF_IDX`/`BCDC_SET_IF_IDX` and
/// `BCDC_DCMD_IF_SHIFT`; `fweh.c` routes `BRCMF_E_IF` and secondary-bsscfg
/// events away from interface 0. Interface-0 queues stay unchanged.
fn smoke_cyw_f2_secondary_ifidx_demux() -> TestResult {
    use crate::brcmfmac::vif_demux::{route, Route};
    if route(54, 0, 0) != Route::Secondary
        || route(16, 0, 0) != Route::Primary
        || route(16, 1, 1) != Route::Secondary
        || route(16, 0, 16) != Route::Invalid
    {
        return TestResult::Fail("event route differs from fweh dispatch");
    }
    let mut runtime = Runtime::new(Bus::default());
    let mut data = vec![0x20, 0, 1, 0];
    data.extend_from_slice(&ethernet());
    let rx = |runtime: &mut Runtime<Bus>, packet| {
        runtime.transport.as_mut().unwrap().rx.push_back(packet);
        runtime.poll()
    };
    // Unregistered ifidx: dropped like brcmf_proto_bcdc_hdrpull -EBADE.
    if rx(&mut runtime, frame(0, CHANNEL_DATA, 8, &data)) != Ok(1)
        || runtime.is_failed()
        || runtime.pop_data().is_some()
        || runtime.pop_vif_data(1).is_some()
    {
        return TestResult::Fail("unopened secondary ifidx data not dropped");
    }
    if runtime.vif_open(1).is_err()
        || runtime.vif_open(0).is_ok()
        || runtime.vif_open(16).is_ok()
        || rx(&mut runtime, frame(1, CHANNEL_DATA, 8, &data)) != Ok(1)
        || runtime.pop_data().is_some()
        || runtime.pop_vif_data(2).is_some()
        || runtime.pop_vif_data(1) != Some(ethernet())
    {
        return TestResult::Fail("secondary ifidx data not demultiplexed");
    }
    // Secondary events are retained only while an owner listens.
    if rx(
        &mut runtime,
        frame(2, CHANNEL_EVENT, 8, &vif_event_body(16, 1, 1)),
    ) != Ok(1)
        || runtime.pop_vif_event().is_some()
        || runtime.pop_event().is_some()
    {
        return TestResult::Fail("unlistened secondary event retained");
    }
    runtime.vif_listen(true);
    if rx(
        &mut runtime,
        frame(3, CHANNEL_EVENT, 8, &vif_event_body(54, 0, 0)),
    ) != Ok(1)
        || rx(
            &mut runtime,
            frame(4, CHANNEL_EVENT, 8, &vif_event_body(16, 1, 1)),
        ) != Ok(1)
        || rx(
            &mut runtime,
            frame(5, CHANNEL_EVENT, 8, &vif_event_body(16, 0, 0)),
        ) != Ok(1)
        || runtime.pop_vif_event().map(|e| e.header.event_type) != Some(54)
        || runtime.pop_vif_event().map(|e| e.header.bsscfg_idx) != Some(1)
        || runtime.pop_vif_event().is_some()
        || runtime.pop_event().map(|e| e.header.event_type) != Some(16)
    {
        return TestResult::Fail("IF/secondary events not separated from interface 0");
    }
    // TX carries BDC flags2 ifidx; an unopened ifidx is refused.
    if runtime.send_data_on(1, &ethernet(), 5).is_err()
        || runtime.send_data_on(2, &ethernet(), 5) != Err(Error::Authority)
        || runtime.send_data(&ethernet(), 5).is_err()
    {
        return TestResult::Fail("secondary transmit admission");
    }
    let tx = &runtime.transport.as_mut().unwrap().tx;
    if tx.len() != 2 || tx[0][12..16] != [0x20, 5, 1, 0] || tx[1][12..16] != [0x20, 5, 0, 0] {
        return TestResult::Fail("BDC flags2 ifidx not encoded");
    }
    // IOCTL ifidx is BCDC_DCMD_IF_SHIFT and the echoed reply completes it.
    runtime.transport.as_mut().unwrap().auto_reply = true;
    if ready(runtime.command_on(1, ioctl::Direction::Get, 262, b"ver\0", 4))
        != Some(Ok(vec![1, 2, 3, 4]))
        || BcdcHeader::decode(&runtime.transport.as_mut().unwrap().tx[2][12..])
            .unwrap()
            .if_idx()
            != 1
    {
        return TestResult::Fail("secondary IOCTL ifidx not encoded/correlated");
    }
    // Linux bcdc.c correlates by request id only: a reply without the
    // ifidx echo still completes the secondary request.
    runtime.transport.as_mut().unwrap().zero_ifidx = true;
    if ready(runtime.command_on(1, ioctl::Direction::Get, 262, b"ver\0", 4))
        != Some(Ok(vec![1, 2, 3, 4]))
    {
        return TestResult::Fail("secondary IOCTL reply required an ifidx echo");
    }
    runtime.transport.as_mut().unwrap().zero_ifidx = false;
    // Close discards queued data; failure clears every secondary record.
    if rx(&mut runtime, frame(9, CHANNEL_DATA, 8, &data)) != Ok(1) || !runtime.vif_close(1) {
        return TestResult::Fail("close");
    }
    if runtime.pop_vif_data(1).is_some() || runtime.send_data_on(1, &ethernet(), 0).is_ok() {
        return TestResult::Fail("closed ifidx kept data authority");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_secondary_ifidx_demux
);

fn smoke_cyw_bcdc_get_reply_validates_whole_query_extent_and_copies_output_prefix() -> TestResult {
    // Linux fwil.c iovar_data_get copies the caller's output prefix from
    // the larger BCDC query buffer. Literal full-buffer replies exercise
    // the actual Runtime command/control parser, not a Station stub.
    for (input, maximum, bytes, declared, expected) in [
        (
            &b"clmload_status\0"[..],
            4usize,
            vec![0; 15],
            15,
            Ok(vec![0; 4]),
        ),
        (
            &b"nmode\0"[..],
            4,
            vec![1, 0, 0, 0, 0xaa, 0xbb],
            6,
            Ok(vec![1, 0, 0, 0]),
        ),
        (
            &b"cur_etheraddr\0"[..],
            6,
            vec![2, 1, 2, 3, 4, 5, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 6, 7],
            14,
            Ok(vec![2, 1, 2, 3, 4, 5]),
        ),
        // A short successful reply stays short; scalar shape belongs to
        // its caller and must not be repaired with invented zero bytes.
        (&b"nmode\0"[..], 4, vec![1, 2, 3], 3, Ok(vec![1, 2, 3])),
        // Reject a reply beyond the original advertised query bound.
        (&b"nmode\0"[..], 4, vec![0; 7], 7, Err(Error::Malformed)),
        (&[][..], 4, vec![0; 6], 6, Err(Error::Malformed)),
        // The requested4-byte prefix fits, but the full declared6-byte
        // reply is truncated; prefix copying must not hide that fault.
        (&b"nmode\0"[..], 4, vec![0; 5], 6, Err(Error::Malformed)),
    ] {
        for ifidx in [0, 1] {
            let mut runtime = Runtime::new(Bus {
                auto_reply: true,
                zero_ifidx: true,
                response_bytes: Some(bytes.clone()),
                response_length: Some(declared),
                ..Bus::default()
            });
            runtime.tx_max = 8;
            let result =
                ready(runtime.command_on(ifidx, ioctl::Direction::Get, 262, input, maximum));
            if result != Some(expected.clone())
                || runtime.pending.is_some() != expected.is_err()
                || runtime.is_failed() != expected.is_err()
                || runtime.pop_data() != Some(ethernet())
            {
                return TestResult::Fail(
                    "BCDC query/output bounds, full native extent or correlation",
                );
            }
            let tx = &runtime.transport.as_ref().unwrap().tx;
            let header = BcdcHeader::decode(&tx[0][12..]).unwrap();
            if tx.len() != 1
                || header.len as usize != maximum.max(input.len())
                || (header.flags & bcdc_flag::IF_MASK) >> 12 != u32::from(ifidx)
            {
                return TestResult::Fail(
                    "BCDC output-prefix copy changed original request identity/extent",
                );
            }
            if expected.is_err()
                && (ready(runtime.command(ioctl::Direction::Get, 1, &[], 4))
                    != Some(Err(Error::Failed))
                    || runtime.transport.as_ref().unwrap().tx.len() != 1)
            {
                return TestResult::Fail("malformed native GET was replayed or its owner released");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_bcdc_get_reply_validates_whole_query_extent_and_copies_output_prefix
);

fn smoke_cyw_f2_padded_action_input_keeps_logical_and_wire_bounds() -> TestResult {
    let mut frame = vec![0; 32];
    frame[0] = 0xd0;
    frame[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame[16..22].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    frame[24..].copy_from_slice(&[4, 9, 0x50, 0x6f, 0x9a, 9, 0, 7]);
    let params = match crate::brcmfmac::p2p_wire::af_params(&frame, 6, 400, 9) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("F2 padded action params"),
    };
    let input = match crate::brcmfmac::vif_wire::bsscfg_iovar(1, b"actframe", &params) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("F2 padded action bsscfg"),
    };
    let mut runtime = Runtime::new(Bus {
        auto_reply: true,
        header_only: true,
        ..Bus::default()
    });
    runtime.tx_max = 8;
    for bad in [
        {
            let mut bad = input.clone();
            bad[1502] = 1;
            bad
        },
        vec![0; 8193],
    ] {
        if ready(runtime.command_on(1, ioctl::Direction::Set, 263, &bad, bad.len()))
            != Some(Err(Error::Malformed))
            || !runtime.transport.as_ref().unwrap().tx.is_empty()
            || runtime.is_failed()
            || runtime.pending.is_some()
        {
            return TestResult::Fail("refused F2 unsent input published or poisoned owner");
        }
    }
    if ready(runtime.command_on(1, ioctl::Direction::Set, 263, &input, input.len()))
        != Some(Ok(Vec::new()))
    {
        return TestResult::Fail("F2 padded Linux action input refused");
    }
    let bytes = &runtime.transport.as_ref().unwrap().tx[0];
    let header = BcdcHeader::decode(&bytes[12..]).unwrap();
    if !header.is_set()
        || header.cmd != 263
        || header.len != 1848
        || header.if_idx() != 1
        || usize::from(HwHeader::decode(bytes).unwrap().length) != 28 + 1502
        || bytes[28..28 + 1502] != input[..1502]
    {
        return TestResult::Fail("F2 logical action length, ifidx or bounded wire prefix differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/cyw43439/runtime",
    smoke_cyw_f2_padded_action_input_keeps_logical_and_wire_bounds
);
