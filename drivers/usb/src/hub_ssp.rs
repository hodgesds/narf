// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB 3.1 extended port status and BOS sublink speed attributes.
//! Mirrors Linux hub_port_wait_reset and get_port_ssp_rate.

use super::{HubError, HubRequest, HubTransport, PortSpeed, PSTAT_CONNECTION, REQ_GET_DESCRIPTOR};

/// The child's speed and its (Rx, Tx) lane counts, the extended port
/// status' zero-based counts plus one (hub.c `hub_port_wait_reset`).
pub(super) async fn port_link(
    transport: &impl HubTransport,
    slot: u8,
    port: u8,
) -> Result<(PortSpeed, (u8, u8)), HubError> {
    let mut status = [0u8; 8];
    let n = transport
        .read(
            slot,
            HubRequest {
                kind: super::RT_DEV_TO_HOST_CLASS_OTHER,
                code: super::REQ_GET_STATUS,
                value: 2, // HUB_EXT_PORT_STATUS
                index: u16::from(port),
            },
            &mut status,
        )
        .await?;
    if n != status.len() {
        return Err(HubError::BadDescriptor);
    }
    if u16::from_le_bytes([status[0], status[1]]) & PSTAT_CONNECTION == 0 {
        return Err(crate::xhci::XhciError::BadPort.into());
    }
    // Speed IDs are local to this hub's BOS descriptor.
    let speed_id = status[4] & 0xf;
    let lanes = (status[5] & 0xf) + 1;
    let link = (lanes, (status[5] >> 4) + 1);
    let request = HubRequest {
        kind: 0x80,
        code: REQ_GET_DESCRIPTOR,
        value: 0x0f00,
        index: 0,
    };
    let mut header = [0u8; 5];
    // An unavailable BOS leaves the child at SuperSpeed (Linux get_port_ssp_rate).
    let Ok(n) = transport.read(slot, request, &mut header).await else {
        return Ok((PortSpeed::Super, link));
    };
    if n != header.len() || header[..2] != [5, 0xf] {
        return Err(HubError::BadDescriptor);
    }
    let size = usize::from(u16::from_le_bytes([header[2], header[3]]));
    // xHCI's control-transfer backing holds one page.
    if !(5..=4096).contains(&size) {
        return Err(HubError::BadDescriptor);
    }
    let mut bos = alloc::vec![0; size];
    let Ok(n) = transport.read(slot, request, &mut bos).await else {
        return Ok((PortSpeed::Super, link));
    };
    if n != size || bos[..5] != header {
        return Err(HubError::BadDescriptor);
    }
    speed_from_capabilities(&bos[5..], header[4], speed_id, lanes).map(|s| (s, link))
}

fn speed_from_capabilities(
    mut caps: &[u8],
    count: u8,
    speed_id: u8,
    lanes: u8,
) -> Result<PortSpeed, HubError> {
    let mut speed = None;
    for _ in 0..count {
        let size = usize::from(*caps.first().ok_or(HubError::BadDescriptor)?);
        if size < 3 || size > caps.len() || caps[1] != 0x10 {
            return Err(HubError::BadDescriptor);
        }
        let (cap, rest) = caps.split_at(size);
        caps = rest;
        if cap[2] != 0xa {
            continue;
        }
        // USB_SSP_CAP_TYPE: SSAC counts sublink speed attributes minus one.
        if cap.len() < 12 || cap.len() != 12 + 4 * (usize::from(cap[4] & 0x1f) + 1) {
            return Err(HubError::BadDescriptor);
        }
        for a in cap[12..].chunks_exact(4) {
            let attr = u32::from_le_bytes([a[0], a[1], a[2], a[3]]);
            let id = (attr & 0xf) as u8;
            if id != speed_id || speed.is_some() {
                continue;
            }
            let symmetric = attr & (1 << 6) == 0;
            let ssp = (attr >> 14) & 3 == 1;
            // An 8-bit mantissa can only reach 5 Gbit/s with the Gbit/s exponent.
            let gbps = (attr >> 16) & 0xff;
            let rate = (lanes == 1 && gbps >= 10) || (lanes == 2 && gbps >= 5);
            speed = Some(if symmetric && ssp && (attr >> 4) & 3 == 3 && rate {
                PortSpeed::SuperPlus
            } else {
                PortSpeed::Super
            });
        }
    }
    if !caps.is_empty() {
        return Err(HubError::BadDescriptor);
    }
    Ok(speed.unwrap_or(PortSpeed::Super))
}
