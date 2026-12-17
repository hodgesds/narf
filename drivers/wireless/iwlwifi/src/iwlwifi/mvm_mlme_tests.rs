// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 userspace MLME owner exchanges against the native model: one
//! AUTHENTICATE (open, then an SAE commit that waits for userspace) from
//! the active link, and one ASSOCIATE through the shared plan's external
//! authentication, accepted and refused.
use super::super::super::runtime;
use super::super::auth::tests::fixture;
use super::*;
use alloc::vec;
use core::{
    future::Future,
    pin::{pin, Pin},
    task::{Context, Poll, Waker},
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_wireless::reg::{RegFlags, RegRule};

const AP: [u8; 6] = [2, 4, 6, 8, 10, 12];

fn poll<T>(future: Pin<&mut impl Future<Output = T>>) -> Poll<T> {
    let result = future.poll(&mut Context::from_waker(Waker::noop()));
    if result.is_pending() {
        narf_scheduler::block_on_spin(narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(
            2_000_000,
        )));
    }
    result
}

fn policy() -> RegulatoryDomain {
    RegulatoryDomain {
        country_code: *b"US",
        rules: vec![RegRule {
            freq_start_mhz: 2402,
            freq_end_mhz: 2422,
            max_bandwidth_mhz: 20,
            max_power_dbm: 10,
            flags: RegFlags::empty(),
            dfs_cac_ms: 0,
        }],
    }
}

/// RFH API4 plus an Authentication frame from the AP: `algorithm`,
/// `transaction`, `status` (the mvm_auth_tests layout).
fn auth_rx(algorithm: u16, transaction: u16, status: u16) -> Vec<u8> {
    let mut bytes = vec![0; 78];
    bytes[..2].copy_from_slice(&30u16.to_le_bytes());
    bytes[12] = 3;
    bytes[32] = 40;
    bytes[34] = 1;
    bytes[48] = 0xb0;
    bytes[52..58].fill(2);
    bytes[58..64].copy_from_slice(&AP);
    bytes[64..70].copy_from_slice(&AP);
    bytes[72..74].copy_from_slice(&algorithm.to_le_bytes());
    bytes[74..76].copy_from_slice(&transaction.to_le_bytes());
    bytes[76..78].copy_from_slice(&status.to_le_bytes());
    bytes
}

/// RFH API4 plus an Association Response with AID 7 and one 1 Mb/s basic
/// rate (the mvm_assoc_tests layout), with `status`.
fn assoc_rx(status: u16) -> Vec<u8> {
    let mut bytes = vec![0; 81];
    bytes[0] = 33;
    bytes[12] = 3;
    bytes[32] = 40;
    bytes[34] = 1;
    bytes[48] = 0x10;
    bytes[52..58].fill(2);
    bytes[58..64].copy_from_slice(&AP);
    bytes[64..70].copy_from_slice(&AP);
    bytes[72] = 1;
    bytes[74..76].copy_from_slice(&status.to_le_bytes());
    bytes[76] = 7;
    bytes[77] = 0xc0;
    bytes[78..].copy_from_slice(&[1, 1, 0x82]);
    bytes
}

fn peer_modify(
    trace: &runtime::model::TxTrace,
    sequence: u16,
    disabled: bool,
) -> Result<(), &'static str> {
    let observed = trace.take().ok_or("missing peer TX MODIFY DMA")?;
    let mut expected = [0; 48];
    expected[0] = 1;
    expected[20] = if disabled { 16 } else { 0 };
    expected[24] = 16;
    if observed.queue != 0
        || observed.bytes.len() != 56
        || observed.bytes[..2] != [0x18, 1]
        || observed.bytes[2..4] != sequence.to_le_bytes()
        || observed.bytes[8..] != expected
    {
        return Err("MLME peer enable/disable is not the v12 masked MODIFY");
    }
    Ok(())
}

/// The 802.11 frame of the management packet the owner sent.
fn sent_frame(trace: &runtime::model::TxTrace) -> Result<Vec<u8>, &'static str> {
    let packet = trace.take().ok_or("missing MLME management packet DMA")?;
    if packet.queue != 23 || packet.bytes.len() < 48 || packet.bytes[0] != 0x1c {
        return Err("MLME frame not on the management queue");
    }
    Ok(packet.bytes[24..].to_vec())
}

fn authentication() -> Result<(), &'static str> {
    let mut f = fixture()?;
    let owner = f.owner.as_mut().unwrap();
    // Open System: Authenticated on transaction 2.
    let open = AuthFrame::from_request(0, &[], &[]).ok_or("open request")?;
    {
        let mut op = pin!(owner.mlme_authenticate_using(&open, || Ok(policy())));
        if !poll(op.as_mut()).is_pending() {
            return Err("MLME authentication did not await the peer enable");
        }
        peer_modify(&f.trace, 6, false)?;
        f.firmware.inject(0x18, 0, 6, &[1, 0, 0, 0]);
        if !poll(op.as_mut()).is_pending() {
            return Err("MLME authentication bypassed the TX receipt");
        }
        let frame = sent_frame(&f.trace)?;
        if frame.len() != 30
            || frame[0] != 0xb0
            || frame[4..10] != AP
            || frame[10..16] != [2; 6]
            || frame[22..24] != [0, 0]
            || frame[24..] != [0, 0, 1, 0, 0, 0]
        {
            return Err("MLME open Authentication frame");
        }
        f.firmware.tx_complete(23, 0x46);
        // A response for another algorithm is not this exchange's.
        f.firmware.inject(0xc1, 0, 0x8000, &auth_rx(3, 1, 0));
        f.firmware.inject(0xc1, 0, 0x8000, &auth_rx(0, 2, 0));
        if !poll(op.as_mut()).is_pending() {
            return Err("MLME authentication bypassed the peer disable");
        }
        peer_modify(&f.trace, 7, true)?;
        f.firmware.inject(0x18, 0, 7, &[1, 0, 0, 0]);
        match poll(op.as_mut()) {
            Poll::Ready(Ok(Some((received, AuthOutcome::Authenticated))))
                if received.len() == 30
                    && received[0] == 0xb0
                    && received[10..16] == AP
                    && received[24..] == [0, 0, 2, 0, 0, 0] => {}
            _ => return Err("MLME open authentication outcome"),
        }
    }
    if owner.phase() != Phase::LinkActive || !owner.hardware.idle_tx_binding(23, 0, 15) {
        return Err("MLME authentication left the peer enabled");
    }
    // SAE commit: the AP's commit continues the state for userspace's
    // confirm; the next frame takes the next sequence number.
    let commit = AuthFrame::from_request(4, &[1, 0, 0, 0, 19, 0], &[]).ok_or("SAE request")?;
    {
        let mut op = pin!(owner.mlme_authenticate_using(&commit, || Ok(policy())));
        if !poll(op.as_mut()).is_pending() {
            return Err("SAE commit did not await the peer enable");
        }
        peer_modify(&f.trace, 8, false)?;
        f.firmware.inject(0x18, 0, 8, &[1, 0, 0, 0]);
        if !poll(op.as_mut()).is_pending() {
            return Err("SAE commit bypassed the TX receipt");
        }
        let frame = sent_frame(&f.trace)?;
        if frame[22..24] != [16, 0] || frame[24..] != [3, 0, 1, 0, 0, 0, 19, 0] {
            return Err("MLME SAE commit frame");
        }
        f.firmware.tx_complete(23, 0x47);
        f.firmware.inject(0xc1, 0, 0x8000, &auth_rx(3, 1, 0));
        if !poll(op.as_mut()).is_pending() {
            return Err("SAE commit bypassed the peer disable");
        }
        peer_modify(&f.trace, 9, true)?;
        f.firmware.inject(0x18, 0, 9, &[1, 0, 0, 0]);
        if !matches!(
            poll(op.as_mut()),
            Poll::Ready(Ok(Some((_, AuthOutcome::Continue))))
        ) {
            return Err("SAE peer commit did not wait for userspace");
        }
    }
    if owner.phase() != Phase::LinkActive || owner.mlme_target() != Some((AP, 1)) {
        return Err("SAE commit lost the prepared owner");
    }
    Ok(())
}
fn smoke_gen2_mlme_authentication_exchange() -> TestResult {
    match authentication() {
        Ok(()) => TestResult::Pass,
        Err("iwlwifi DMA allocation failed") => {
            TestResult::Skip("iwlwifi fixture DMA allocation failed")
        }
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2",
    smoke_gen2_mlme_authentication_exchange
);

fn association(status: u16) -> Result<(), &'static str> {
    let mut f = fixture()?;
    let owner = f.owner.as_mut().unwrap();
    if owner.mlme_check(b"net", SecurityMode::Open, &[]).is_err()
        || owner.mlme_check(b"other", SecurityMode::Open, &[]).is_ok()
    {
        return Err("MLME association admission");
    }
    {
        let mut op = pin!(owner.mlme_associate_using(
            b"net",
            SecurityMode::Open,
            &[],
            None,
            || Ok(policy())
        ));
        if !poll(op.as_mut()).is_pending() {
            return Err("MLME association did not await the peer enable");
        }
        peer_modify(&f.trace, 6, false)?;
        f.firmware.inject(0x18, 0, 6, &[1, 0, 0, 0]);
        if !poll(op.as_mut()).is_pending() {
            return Err("MLME association bypassed the TX receipt");
        }
        // The CONNECT request of the same plan (mvm_assoc_tests), as the
        // first MLME frame of this owner.
        let mut expected = vec![0; 24];
        expected[4..10].copy_from_slice(&AP);
        expected[10..16].fill(2);
        expected[16..22].copy_from_slice(&AP);
        expected.extend_from_slice(&[1, 0, 5, 0, 0, 3, b'n', b'e', b't', 1, 1, 0x82]);
        if sent_frame(&f.trace)? != expected {
            return Err("MLME Association Request differs from the plan's");
        }
        f.firmware.tx_complete(23, 0x46);
        f.firmware.inject(0xc1, 0, 0x8000, &assoc_rx(status));
        if !poll(op.as_mut()).is_pending() {
            return Err("MLME association bypassed the peer disable");
        }
        peer_modify(&f.trace, 7, true)?;
        f.firmware.inject(0x18, 0, 7, &[1, 0, 0, 0]);
        if status != 0 {
            match poll(op.as_mut()) {
                Poll::Ready(Ok(Some((frame, false))))
                    if frame[0] == 0x10 && frame[26..28] == status.to_le_bytes() => {}
                _ => return Err("MLME refusal did not return the response frame"),
            }
        } else {
            for (sequence, opcode, group) in [(8, 0x18, 0), (9, 9, 3), (10, 8, 3)] {
                if !poll(op.as_mut()).is_pending() {
                    return Err("MLME association skipped a station receipt");
                }
                f.firmware.inject(
                    opcode,
                    group,
                    sequence,
                    if opcode == 0x18 { &[1, 0, 0, 0] } else { &[] },
                );
            }
            match poll(op.as_mut()) {
                Poll::Ready(Ok(Some((frame, true))))
                    if frame[0] == 0x10 && frame[28..30] == [7, 0xc0] => {}
                _ => return Err("MLME association did not return the response frame"),
            }
        }
    }
    let phase = if status == 0 {
        Phase::Associated
    } else {
        Phase::LinkActive
    };
    if owner.phase() != phase || !owner.hardware.idle_tx_binding(23, 0, 15) {
        return Err("MLME association owner state");
    }
    Ok(())
}
fn smoke_gen2_mlme_association_accept_and_refusal() -> TestResult {
    match association(0).and_then(|()| association(17)) {
        Ok(()) => TestResult::Pass,
        Err("iwlwifi DMA allocation failed") => {
            TestResult::Skip("iwlwifi fixture DMA allocation failed")
        }
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2",
    smoke_gen2_mlme_association_accept_and_refusal
);
