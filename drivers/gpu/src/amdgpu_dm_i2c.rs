// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD display DDC lines as I2C adapters, named as `amdgpu_dm_create_i2c`
//! names them ("AMDGPU DM i2c hw bus <N>", N the DC link index) and parented
//! to the GPU's PCI function, so `/dev/i2c-<N>` reaches a monitor's DDC/CI
//! (0x37) and EDID (0x50) targets for ddcutil and i2c-tools.
//!
//! Linux registers one adapter per DC link in `amdgpu_dm_connector_init`.
//! Its `amdgpu_dm_i2c_xfer` turns the messages into one `i2c_command`
//! (default engine, 100 kHz; only `I2C_M_RD` is looked at) for
//! `dc_submit_i2c` on that link's DDC. Any failure is `-EIO`, and success
//! returns the message count. `amdgpu_dm_i2c_func` is `I2C_FUNC_I2C |
//! I2C_FUNC_SMBUS_EMUL`.
//!
//! Registered here: the HDMI connectors of the APUs (DCN2.1 Renoir,
//! DCN3.1.x Phoenix / Raphael, DCN3.5). A transfer goes through the native
//! DDC owner the APU display platform already uses for HDMI detection, SCDC
//! and modesets (`amdgpu_apu_hdmi::Detection`, one async mutex). A ddcutil
//! transfer therefore queues behind those users instead of racing them for
//! the shared I2C engine. N is the connector's index in the VBIOS
//! display-path table, which is the order `create_links` builds DC links in.
//!
//! LINUX-GAP: not every Linux adapter is registered:
//! - APU DP / eDP links get no "AMDGPU DM i2c hw bus" adapter. Their pads
//!   belong to DMUB AUX, and the native owner is limited to HDMI pads.
//! - No DP link gets the "AMDGPU DM aux hw bus <N>" I2C-over-AUX adapter
//!   (`drm_dp_aux_register`), because NARF's DMUB AUX path has no
//!   I2C-over-AUX request.
//! - Navi48 (DCN4.0.1) gets no adapters. Its native DDC engine
//!   (`amdgpu_ddc_navi48`) runs only EDID / SCDC / DDC/CI-shaped
//!   transactions, and its owner lives inside the boot owner.
//! - The "AMDGPU DM i2c OEM bus" is not registered.
//! - N counts only the display paths NARF's inventory parses. On a board
//!   where it skips a path, later links get a lower N than Linux gives.
//!
//! A message to an address above 0x7f fails with `-EIO` here; Linux
//! truncates it into the 8-bit `i2c_payload.address`.
//!
//! Ref: drivers/gpu/drm/amd/display/amdgpu_dm/amdgpu_dm_connector.c
//! (`amdgpu_dm_i2c_xfer`, `amdgpu_dm_i2c_func`, `amdgpu_dm_create_i2c`,
//! `amdgpu_dm_connector_init`), dc/core/dc.c (`create_links`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_drivers_i2c::msg_flags::I2C_M_RD;
use narf_drivers_i2c::smbus::I2cFunc;
use narf_drivers_i2c::xfer::errno::EIO;
use narf_drivers_i2c::{I2cBus, I2cError, I2cMsg, I2cOp};

use crate::amdgpu_navi22_display::{Display, Message};

/// The failure `dc_submit_i2c` reports (Linux `-EIO`).
const SUBMIT_FAILED: I2cError = I2cError::Abort(0);

/// A display's DDC owner: `dc_submit_i2c` on one of its connectors.
#[async_trait]
pub(crate) trait DdcOwner: Send + Sync + 'static {
    /// Run `messages` as one I2C transaction on connector `index`. False
    /// when the owner refuses or the transaction fails.
    async fn submit_i2c(&self, index: usize, messages: &mut [Message<'_>]) -> bool;
}

/// The APU HDMI owner: its mutex is the one detection, SCDC and modesets
/// take.
#[async_trait]
impl DdcOwner for narf_lib::mutex::Mutex<Display> {
    async fn submit_i2c(&self, index: usize, messages: &mut [Message<'_>]) -> bool {
        self.lock().await.i2c(index, messages).await.is_ok()
    }
}

/// One DC link's DDC as an I2C adapter (`struct amdgpu_i2c_adapter`).
pub(crate) struct DmI2cAdapter<O: DdcOwner> {
    /// Registry key: unique per GPU and link.
    key: String,
    /// `"AMDGPU DM i2c hw bus <link>"`.
    adapter_name: String,
    parent: Option<String>,
    owner: Arc<O>,
    /// The connector's index in the owner.
    index: usize,
}

impl<O: DdcOwner> core::fmt::Debug for DmI2cAdapter<O> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DmI2cAdapter")
            .field("key", &self.key)
            .field("adapter_name", &self.adapter_name)
            .field("parent", &self.parent)
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

impl<O: DdcOwner> DmI2cAdapter<O> {
    /// `amdgpu_dm_create_i2c` for DC link `link`, transferring through
    /// connector `index` of `owner`.
    pub(crate) fn new(key: String, link: u32, owner: Arc<O>, index: usize) -> Self {
        Self {
            key,
            adapter_name: crate::drm_i2c::amdgpu_dm_i2c_name(link),
            parent: None,
            owner,
            index,
        }
    }

    /// `dc_submit_i2c`: all messages as one command.
    async fn submit(&self, messages: &mut [Message<'_>]) -> Result<(), I2cError> {
        if self.owner.submit_i2c(self.index, messages).await {
            Ok(())
        } else {
            Err(SUBMIT_FAILED)
        }
    }
}

#[async_trait]
impl<O: DdcOwner> I2cBus for DmI2cAdapter<O> {
    async fn transfer(&self, addr: u8, ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        if addr > 0x7f {
            return Err(SUBMIT_FAILED);
        }
        // `i2c_payload.data` is one pointer for both directions; writes go
        // out from copies.
        let mut copies: Vec<Vec<u8>> = ops
            .iter()
            .map(|op| match op {
                I2cOp::Write(data) => data.to_vec(),
                I2cOp::Read(_) => Vec::new(),
            })
            .collect();
        let mut messages: Vec<Message<'_>> = ops
            .iter_mut()
            .zip(copies.iter_mut())
            .map(|(op, copy)| match op {
                I2cOp::Write(_) => Message {
                    address: addr,
                    write: true,
                    data: copy.as_mut_slice(),
                },
                I2cOp::Read(buf) => Message {
                    address: addr,
                    write: false,
                    data: buf,
                },
            })
            .collect();
        self.submit(&mut messages).await
    }

    /// `amdgpu_dm_i2c_xfer`: each `i2c_msg` a payload, written unless
    /// `I2C_M_RD`; the message count on success.
    async fn master_xfer(&self, msgs: &mut [I2cMsg<'_>]) -> Result<usize, I2cError> {
        if msgs.iter().any(|m| m.addr > 0x7f) {
            return Err(SUBMIT_FAILED);
        }
        let n = msgs.len();
        let mut messages: Vec<Message<'_>> = msgs
            .iter_mut()
            .map(|m| Message {
                address: m.addr as u8,
                write: m.flags & I2C_M_RD == 0,
                data: &mut *m.buf,
            })
            .collect();
        self.submit(&mut messages).await?;
        Ok(n)
    }

    fn name(&self) -> &str {
        &self.key
    }

    fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    fn sysfs_parent(&self) -> Option<String> {
        self.parent.clone()
    }

    /// `amdgpu_dm_i2c_func`.
    fn functionality(&self) -> I2cFunc {
        I2cFunc::I2C | I2cFunc::SMBUS_EMUL
    }

    /// `amdgpu_dm_i2c_xfer` has one failure: `-EIO`.
    fn linux_errno(&self, e: I2cError) -> i32 {
        match e {
            SUBMIT_FAILED => EIO,
            e => narf_drivers_i2c::xfer::default_errno(self.functionality(), e),
        }
    }
}

/// `amdgpu_dm_connector_init`'s `devm_i2c_add_adapter` for every HDMI
/// connector of the APU display owner `detector`. Call it before anything
/// else can hold the owner's mutex. Returns how many adapters registered.
pub(crate) fn install_apu_hdmi(detector: &crate::amdgpu_apu_hdmi::Detection) -> usize {
    let parent = crate::amdgpu::pci_device().and_then(|d| crate::drm_i2c::pci_parent(&d));
    let Some((card, paths)) = crate::amdgpu::with_controller(|gpu| {
        let bios = gpu.vbios.as_ref()?.bytes();
        let paths = crate::amdgpu_dcn_inventory::display_paths(gpu, bios).ok()?;
        Some((gpu.regs.phys.raw(), paths))
    })
    .flatten() else {
        return 0;
    };
    let links: Vec<(usize, u32)> = {
        let Some(display) = detector.try_lock() else {
            return 0;
        };
        display
            .connectors()
            .iter()
            .enumerate()
            .filter_map(|(index, c)| {
                let link = paths.iter().position(|p| *p == c.path)?;
                Some((index, u32::try_from(link).ok()?))
            })
            .collect()
    };
    let mut registered = 0;
    for (index, link) in links {
        let mut adapter = DmI2cAdapter::new(
            format!("amdgpu-dm-i2c-{card:x}-{link}"),
            link,
            detector.clone(),
            index,
        );
        adapter.parent = parent.clone();
        if crate::drm_i2c::register(card, Arc::new(adapter)).is_some() {
            registered += 1;
        }
    }
    registered
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dm_i2c_tests.rs"]
mod tests;
