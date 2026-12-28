// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMDGPU DM AUX smokes over a fake DMUB whose replies go through the
//! driver's `DMUB_OUT_CMD__DP_AUX_REPLY` decoding: the request actions and
//! errno mapping of `dm_dp_aux_transfer`, one "AMDGPU DM aux hw bus <N>"
//! channel per DP-signal path, an EDID read over I2C-over-AUX and a DPCD
//! read through `/dev/drm_dp_aux<N>`.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_drivers_i2c::msg_flags::I2C_M_RD;
use narf_drivers_i2c::xfer::errno::EREMOTEIO;
use narf_drivers_i2c::{registry, I2cMsg};
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use super::*;
use crate::amdgpu_dmub::aux_transfer_reply;

/// A `DMUB_OUT_CMD__DP_AUX_REPLY` for AUX engine `instance`: firmware
/// `result`, reply `command` and reply bytes.
fn dmub_reply(instance: u8, result: u8, command: u8, data: &[u8]) -> [u8; 64] {
    let mut r = [0u8; 64];
    r[0] = 1;
    r[3] = 28;
    r[8] = instance;
    r[9] = result;
    r[12] = command;
    r[13] = data.len() as u8;
    r[16..16 + data.len()].copy_from_slice(data);
    r
}

/// A DMUB in front of one sink per AUX engine: a 256-byte DPCD (AUX NACK
/// past it), an EEPROM at 0x50 whose bytes are 0xe0 + index, I2C NACK at
/// other addresses. `fail` makes every request a firmware error.
#[derive(Debug)]
struct FakeDmub {
    /// `(instance, action, address, length)` of every request.
    log: SharedRegistryLock<Vec<(u8, u8, u32, usize)>>,
    dpcd: SharedRegistryLock<Vec<u8>>,
    fail: AtomicU8,
}

struct Held<'a>(&'a FakeDmub);

#[async_trait]
impl DmubAux for Held<'_> {
    async fn aux_transfer(
        &mut self,
        channel: Channel,
        instance: u8,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> Result<AuxReply, Failure> {
        let d = self.0;
        if channel != Channel::Legacy {
            return Err(Failure::Other);
        }
        d.log.lock().push((instance, action, address, data.len()));
        let at = address as usize;
        let len = data.len();
        let reply = match action {
            _ if d.fail.load(Ordering::Acquire) != 0 => {
                dmub_reply(instance, d.fail.load(Ordering::Acquire), 0, &[])
            }
            0x90 | 0x80 if at + len > 0x100 => dmub_reply(instance, 0, 0x01, &[]),
            0x90 => dmub_reply(instance, 0, 0, &d.dpcd.lock()[at..at + len]),
            0x80 => {
                d.dpcd.lock()[at..at + len].copy_from_slice(data);
                dmub_reply(instance, 0, 0, &[])
            }
            // I2C NACK, in the top nibble as the firmware reports it.
            _ if address != 0x50 => dmub_reply(instance, 0, 0x40, &[]),
            0x10 | 0x50 => {
                let bytes: Vec<u8> = (0..len).map(|i| 0xe0 + i as u8).collect();
                dmub_reply(instance, 0, 0, &bytes)
            }
            _ => dmub_reply(instance, 0, 0, &[]),
        };
        aux_transfer_reply(&reply, data).map_err(|e| match e {
            crate::amdgpu_dmub::Error::Firmware(code) => Failure::Firmware(code),
            _ => Failure::Other,
        })
    }
}

#[async_trait]
impl DmAuxOwner for FakeDmub {
    async fn lock(&self) -> Box<dyn DmubAux + '_> {
        Box::new(Held(self))
    }
}

fn smoke_amdgpu_dm_aux_actions_and_results() -> TestResult {
    // dm_dp_aux_fill_payload_flags + dc_process_dmub_aux_transfer_async.
    let actions = [
        (0x0, 0x00),
        (0x4, 0x40),
        (0x1, 0x10),
        (0x5, 0x50),
        (0x2, 0x00),
        (0x6, 0x40),
        (0x8, 0x80),
        (0x9, 0x90),
    ];
    if actions
        .iter()
        .any(|(req, act)| request_action(*req) != *act)
    {
        return TestResult::Fail("DMUB AUX actions differ from DC's");
    }
    let errnos = [
        (Failure::Firmware(1), 5),
        (Failure::Firmware(4), 5),
        (Failure::Firmware(6), 5),
        (Failure::Firmware(7), 5),
        (Failure::Firmware(2), 16),
        (Failure::Firmware(5), 16),
        (Failure::Firmware(3), 110),
        (Failure::Firmware(9), 1),
        (Failure::Busy, 16),
        (Failure::Timeout, 110),
        (Failure::Other, 5),
    ];
    if errnos.iter().any(|(f, e)| failure_errno(*f) != *e) {
        return TestResult::Fail("errnos differ from dm_dp_aux_transfer_result");
    }
    let r = |reply, length, first| AuxReply {
        reply,
        length,
        first,
    };
    let results = [
        // Write: ACK with no byte took it all; a byte is the partial count;
        // a NACK or DEFER took nothing.
        (0x4, 3, r(0, 0, 0), 3),
        (0x4, 3, r(0, 1, 2), 2),
        (0x8, 3, r(1, 0, 0), 0),
        // A bare write status update takes the byte unclamped.
        (0x6, 0, r(0, 1, 0), 0),
        // Read: the reply length, bounded by the request.
        (0x5, 4, r(0, 4, 0), 4),
        (0x9, 4, r(0, 2, 0), 2),
        (0x9, 4, r(0, 6, 0), 4),
    ];
    if results
        .iter()
        .any(|(req, size, reply, want)| transfer_result(*req, *size, *reply) != *want)
    {
        return TestResult::Fail("transfer results differ from dm_dp_aux_transfer");
    }
    // The outbox reply: the top nibble wins, a firmware error fails, the
    // length is bounded to the 16-byte buffer.
    let mut out = [0u8; 2];
    let nack = aux_transfer_reply(&dmub_reply(0, 0, 0x40, &[]), &mut out);
    let defer = aux_transfer_reply(&dmub_reply(0, 0, 0x02, &[]), &mut out);
    let mut long = dmub_reply(0, 0, 0, &[7, 8]);
    long[13] = 40;
    let bounded = aux_transfer_reply(&long, &mut out);
    if nack.map(|r| r.reply) != Ok(4)
        || defer.map(|r| r.reply) != Ok(2)
        || aux_transfer_reply(&dmub_reply(0, 3, 0, &[]), &mut out)
            != Err(crate::amdgpu_dmub::Error::Firmware(3))
        || bounded.map(|r| r.length) != Ok(16)
        || out != [7, 8]
    {
        return TestResult::Fail("DMUB AUX reply decoding");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu_dm_aux",
    smoke_amdgpu_dm_aux_actions_and_results
);

fn path(connector: Connector, aux: Option<u8>) -> Path {
    Path {
        connector,
        connector_instance: 1,
        transmitter: 0,
        aux,
        hpd: 0,
        device_tag: 0,
        max_speed_mhz: 0,
    }
}

fn smoke_amdgpu_dm_aux_channels() -> TestResult {
    let card = 0xfeed_0000u64;
    let paths = [
        path(Connector::HdmiTypeA, Some(1)),
        path(Connector::DisplayPort, Some(2)),
        path(Connector::EmbeddedDisplayPort, Some(0)),
        path(Connector::Other(24), None),
        path(Connector::Other(24), Some(3)),
    ];
    let dmub = Arc::new(FakeDmub {
        log: SharedRegistryLock::new(Vec::new()),
        dpcd: SharedRegistryLock::new((0..0x100).map(|i| i as u8).collect()),
        fail: AtomicU8::new(0),
    });
    if install(card, &paths, dmub.clone(), None) != 3 {
        return TestResult::Fail("one channel per DP / eDP / USB-C path with an AUX line");
    }
    let r = (|| {
        let channels = crate::drm_dp_helper::channels_of(card);
        let names: Vec<String> = channels
            .iter()
            .map(|(a, _)| String::from(a.name()))
            .collect();
        if names
            != [
                "AMDGPU DM aux hw bus 1",
                "AMDGPU DM aux hw bus 2",
                "AMDGPU DM aux hw bus 4",
            ]
        {
            return Err("channels must be named after their DC link index");
        }
        let (aux, adapter) = &channels[0];
        let bus = adapter.bus();
        if bus.adapter_name() != "AMDGPU DM aux hw bus 1"
            || bus.name() != "amdgpu-dm-aux-feed0000-1"
            || bus.functionality() != crate::drm_dp_helper::i2c_functionality()
            || registry::find("amdgpu-dm-aux-feed0000-4").is_none()
        {
            return Err("the I2C adapter carries the channel name and drm_dp_i2c_functionality");
        }
        // An EDID read on link 1, AUX engine 2.
        let mut offset = [0u8];
        let mut edid = [0u8; 20];
        let mut msgs = [
            I2cMsg {
                addr: 0x50,
                flags: 0,
                buf: &mut offset,
            },
            I2cMsg {
                addr: 0x50,
                flags: I2C_M_RD,
                buf: &mut edid,
            },
        ];
        if narf_scheduler::block_on_spin(bus.master_xfer(&mut msgs)) != Ok(2)
            || edid[..16]
                .iter()
                .enumerate()
                .any(|(i, b)| *b != 0xe0 + i as u8)
            || edid[16..] != [0xe0, 0xe1, 0xe2, 0xe3]
        {
            return Err("an EDID read over I2C-over-AUX returns the sink's bytes");
        }
        let want = vec![
            (2, 0x40, 0x50, 0),
            (2, 0x40, 0x50, 1),
            (2, 0x50, 0x50, 0),
            (2, 0x50, 0x50, 16),
            (2, 0x50, 0x50, 4),
            (2, 0x10, 0x50, 0),
        ];
        if *dmub.log.lock() != want {
            return Err("DMUB actions of an EDID read: bare, MOT chunks, closing read");
        }
        let mut byte = [0u8];
        let mut msgs = [I2cMsg {
            addr: 0x37,
            flags: I2C_M_RD,
            buf: &mut byte,
        }];
        let nack = narf_scheduler::block_on_spin(bus.master_xfer(&mut msgs));
        if nack.map_err(|e| bus.linux_errno(e)) != Err(EREMOTEIO) {
            return Err("an I2C NACK from DMUB is -EREMOTEIO");
        }
        // DPCD through /dev/drm_dp_aux<N>.
        dmub.log.lock().clear();
        let dev = crate::drm_dp_aux_dev::devnode_of(aux).ok_or("channel has no aux device")?;
        let mut buf = [0u8; 20];
        if narf_scheduler::block_on_spin(crate::drm_dp_aux_dev::read(&dev, 0x40, &mut buf))
            != Ok(20)
            || buf.iter().enumerate().any(|(i, b)| *b != 0x40 + i as u8)
            || *dmub.log.lock() != [(2, 0x90, 0x40, 16), (2, 0x90, 0x50, 4)]
        {
            return Err("a DPCD read through the aux device: DPCD_READ actions");
        }
        dmub.fail.store(3, Ordering::Release);
        let timeout = narf_scheduler::block_on_spin(crate::drm_dp_aux_dev::read(&dev, 0, &mut buf));
        dmub.fail.store(0, Ordering::Release);
        if timeout != Err(FsError::TransferTimedOut) {
            return Err("AUX_RET_ERROR_TIMEOUT is -ETIMEDOUT");
        }
        Ok(())
    })();
    let gone = crate::drm_dp_helper::unregister_card(card);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if gone != 3 || registry::find("amdgpu-dm-aux-feed0000-1").is_some() {
        return TestResult::Fail("the card's channels go with it");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/amdgpu_dm_aux", smoke_amdgpu_dm_aux_channels);
