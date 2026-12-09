// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD display AUX channels as DRM DP AUX channels: one per DP / eDP /
//! USB-C link, named as `amdgpu_dm_initialize_dp_connector` names it
//! ("AMDGPU DM aux hw bus <N>", N the DC link index), with its I2C-over-AUX
//! adapter (what ddcutil reaches DP, eDP and USB-C monitors through) and
//! its `/dev/drm_dp_aux<N>` node ([`crate::drm_dp_helper::register`]).
//!
//! The transfer is `dm_dp_aux_transfer` over the DMUB AUX path
//! (`dc_process_dmub_aux_transfer_async` +
//! `amdgpu_dm_process_dmub_aux_transfer_sync`): the request becomes a
//! `DMUB_CMD__DP_AUX_ACCESS` action (I2C write / read, with MOT, or DPCD
//! write / read; a write-status-update request is sent as the I2C write it
//! updates, as DC does), writes go out from a copy, and the reply nibble
//! comes back as `msg->reply`. A write's reply byte is the sink's
//! partial-write count; a write with no reply byte and an ACK took every
//! byte. A transport failure becomes `dm_dp_aux_transfer_result`'s errno:
//! a timeout `-ETIMEDOUT`, an engine that could not be acquired or an
//! invalid reply `-EBUSY`, any other failure `-EIO`.
//!
//! Serialization: every transfer runs under the APU display owner's lock
//! (`amdgpu_platform::aux_owner`), the async mutex the display task holds
//! across its DMUB boot, sink discovery, AUX link training and modesets.
//! An I2C transfer or a DPCD access takes it once for all its AUX requests,
//! as Linux holds `hw_mutex`.
//!
//! N is the path's index in the VBIOS display-path table, which is the
//! order `create_links` builds DC links in (as for the "AMDGPU DM i2c hw
//! bus <N>" adapters). The DPCD probe read is off (`drm_dp_dpcd_set_probe`
//! false in `amdgpu_dm_initialize_dp_connector`).
//!
//! LINUX-GAP:
//! - The adapters and devices are parented to the GPU's PCI function, not
//!   to the connector device (`aux->dev = connector->kdev`): NARF's APU
//!   card publishes one inherited-mode connector, not a DRM connector per
//!   DC link. For the same reason no connector links them as `ddc`.
//! - USB4 DPIA links (`create_dpia_links`) get no channel; their AUX goes
//!   through `AUX_CHANNEL_DPIA` and NARF numbers no DPIA link.
//! - Navi48 and other dGPUs get none (see `amdgpu_dm_i2c`'s notes).
//! - N counts only the display paths NARF's inventory parses.
//! - `aux_hpd_discon_quirk` (an HPD-low reply to the first MST sideband
//!   write treated as success) is not applied.
//!
//! Ref: drivers/gpu/drm/amd/display/amdgpu_dm/amdgpu_dm_mst_types.c
//! (`dm_dp_aux_transfer`, `dm_dp_aux_transfer_result`,
//! `dm_dp_aux_fill_payload_flags`, `amdgpu_dm_initialize_dp_connector`),
//! amdgpu_dm_dmub.c (`amdgpu_dm_process_dmub_aux_transfer_sync`),
//! dc/core/dc.c (`dc_process_dmub_aux_transfer_async`),
//! dc/link/link_factory.c (`construct_phy`: DP, eDP, MXM and USB-C
//! connectors are DP signals).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use async_trait::async_trait;
use narf_drivers_i2c::xfer::errno::{EBUSY, EIO, ETIMEDOUT};

use crate::amdgpu_dcn_inventory::{Connector, Path};
use crate::amdgpu_dmub::{AuxReply, Channel};
use crate::drm_dp_helper::{
    AuxMsg, DpAux, DpAuxBus, DpAuxTransfer, DP_AUX_I2C_MOT, DP_AUX_I2C_READ,
    DP_AUX_I2C_WRITE_STATUS_UPDATE, DP_AUX_NATIVE_WRITE, E2BIG,
};

/// `EPERM`: the `-1` `amdgpu_dm_process_dmub_aux_transfer_sync` returns,
/// which `dm_dp_aux_transfer_result` passes through for a result code it
/// does not name.
const EPERM: i32 = 1;

/// Why the DMUB transport gave no reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The firmware's `aux_return_code_type`.
    Firmware(u8),
    /// No booted transport, or the inbox was full
    /// (`AUX_RET_ERROR_ENGINE_ACQUIRE`).
    Busy,
    /// No reply in time (`AUX_RET_ERROR_TIMEOUT`).
    Timeout,
    /// Anything else (a refused request, a malformed reply).
    Other,
}

/// `dm_dp_aux_transfer_result`.
pub(crate) fn failure_errno(failure: Failure) -> i32 {
    match failure {
        // AUX_RET_ERROR_UNKNOWN, _HPD_DISCON, _INVALID_OPERATION,
        // _PROTOCOL_ERROR.
        Failure::Firmware(1 | 4 | 6 | 7) => EIO,
        // AUX_RET_ERROR_INVALID_REPLY, _ENGINE_ACQUIRE.
        Failure::Firmware(2 | 5) => EBUSY,
        // AUX_RET_ERROR_TIMEOUT.
        Failure::Firmware(3) => ETIMEDOUT,
        Failure::Firmware(_) => EPERM,
        Failure::Busy => EBUSY,
        Failure::Timeout => ETIMEDOUT,
        Failure::Other => EIO,
    }
}

fn loader_failure(error: crate::amdgpu_dmub_boot::Error) -> Failure {
    use crate::amdgpu_dmub::Error as Dmub;
    use crate::amdgpu_dmub_boot::Error as Loader;
    match error {
        Loader::Busy | Loader::Transport(Dmub::Busy) => Failure::Busy,
        Loader::Transport(Dmub::Timeout) => Failure::Timeout,
        Loader::Transport(Dmub::Firmware(code)) => Failure::Firmware(code),
        _ => Failure::Other,
    }
}

/// A locked display owner's DMUB AUX request.
#[async_trait]
pub(crate) trait DmubAux: Send {
    async fn aux_transfer(
        &mut self,
        channel: Channel,
        instance: u8,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> Result<AuxReply, Failure>;
}

/// A display owner whose lock serializes its AUX users.
#[async_trait]
pub(crate) trait DmAuxOwner: Send + Sync + core::fmt::Debug + 'static {
    async fn lock(&self) -> Box<dyn DmubAux + '_>;
}

#[async_trait]
impl DmubAux for crate::amdgpu_platform::AuxOwner {
    async fn aux_transfer(
        &mut self,
        channel: Channel,
        instance: u8,
        action: u8,
        address: u32,
        data: &mut [u8],
    ) -> Result<AuxReply, Failure> {
        crate::amdgpu_platform::AuxOwner::aux_transfer(
            self, channel, instance, action, address, data,
        )
        .await
        .map_err(loader_failure)
    }
}

/// The APU display owner (`amdgpu_platform`).
#[derive(Debug)]
struct ApuDisplay;

#[async_trait]
impl DmAuxOwner for ApuDisplay {
    async fn lock(&self) -> Box<dyn DmubAux + '_> {
        Box::new(crate::amdgpu_platform::aux_owner().await)
    }
}

/// One DC link's AUX channel (`struct amdgpu_dm_dp_aux`).
#[derive(Debug)]
pub(crate) struct DmAuxBus<O: DmAuxOwner> {
    owner: Arc<O>,
    channel: Channel,
    /// `ddc_hw_inst`: the link's AUX engine.
    instance: u8,
}

impl<O: DmAuxOwner> DmAuxBus<O> {
    pub(crate) fn new(owner: Arc<O>, channel: Channel, instance: u8) -> Self {
        Self {
            owner,
            channel,
            instance,
        }
    }
}

/// [`DmAuxBus`] with its owner locked.
struct Locked<'a> {
    owner: Box<dyn DmubAux + 'a>,
    channel: Channel,
    instance: u8,
}

/// `dc_process_dmub_aux_transfer_async`'s action for the payload
/// `dm_dp_aux_fill_payload_flags` makes of `request`.
pub(crate) fn request_action(request: u8) -> u8 {
    let i2c_over_aux = request & DP_AUX_NATIVE_WRITE == 0;
    let write = request & DP_AUX_I2C_READ == 0;
    let mot = request & DP_AUX_I2C_MOT != 0;
    match (i2c_over_aux, write, mot) {
        (true, true, false) => 0x00,  // DP_AUX_REQ_ACTION_I2C_WRITE
        (true, false, false) => 0x10, // DP_AUX_REQ_ACTION_I2C_READ
        (true, true, true) => 0x40,   // DP_AUX_REQ_ACTION_I2C_WRITE_MOT
        (true, false, true) => 0x50,  // DP_AUX_REQ_ACTION_I2C_READ_MOT
        (false, true, _) => 0x80,     // DP_AUX_REQ_ACTION_DPCD_WRITE
        (false, false, _) => 0x90,    // DP_AUX_REQ_ACTION_DPCD_READ
    }
}

/// `dm_dp_aux_transfer`'s result for request `request` of `size` bytes
/// and its DMUB reply (`amdgpu_dm_process_dmub_aux_transfer_sync`'s
/// return, then the write fix-up).
pub(crate) fn transfer_result(request: u8, size: usize, reply: AuxReply) -> usize {
    let write = request & DP_AUX_I2C_READ == 0;
    let wsu = request & DP_AUX_I2C_WRITE_STATUS_UPDATE != 0;
    // A read of nothing has no data buffer: the reply length as it came.
    let ret = if reply.length != 0 && (write || size != 0) {
        if wsu {
            reply.length
        } else {
            reply.length.min(size)
        }
    } else {
        reply.length
    };
    if !write {
        ret
    } else if ret != 0 {
        // One byte: the partially written count.
        usize::from(reply.first)
    } else if reply.reply == 0 {
        // I2C_ACK | AUX_ACK.
        size
    } else {
        // An AUX or I2C DEFER / NACK.
        0
    }
}

#[async_trait]
impl DpAuxTransfer for Locked<'_> {
    /// `dm_dp_aux_transfer`.
    async fn transfer(&mut self, msg: &mut AuxMsg<'_>) -> Result<usize, i32> {
        let size = msg.buffer.len();
        if size > 16 {
            return Err(E2BIG);
        }
        let write = msg.request & DP_AUX_I2C_READ == 0;
        let action = request_action(msg.request);
        let reply = if write {
            let mut copy = [0u8; 16];
            copy[..size].copy_from_slice(msg.buffer);
            self.owner
                .aux_transfer(
                    self.channel,
                    self.instance,
                    action,
                    msg.address,
                    &mut copy[..size],
                )
                .await
        } else {
            self.owner
                .aux_transfer(self.channel, self.instance, action, msg.address, msg.buffer)
                .await
        };
        let reply = reply.map_err(failure_errno)?;
        msg.reply = reply.reply;
        Ok(transfer_result(msg.request, size, reply))
    }
}

#[async_trait]
impl<O: DmAuxOwner> DpAuxBus for DmAuxBus<O> {
    async fn lock(&self) -> Result<Box<dyn DpAuxTransfer + '_>, i32> {
        Ok(Box::new(Locked {
            owner: self.owner.lock().await,
            channel: self.channel,
            instance: self.instance,
        }))
    }
}

/// Whether a VBIOS connector is a DP signal (`construct_phy`).
fn dp_signal(connector: Connector) -> bool {
    // linux-lit: 21=CONNECTOR_ID_MXM, 24=CONNECTOR_ID_USBC
    matches!(
        connector,
        Connector::DisplayPort | Connector::EmbeddedDisplayPort | Connector::Other(21 | 24)
    )
}

/// `amdgpu_dm_initialize_dp_connector` + `drm_dp_aux_register` for each
/// DP-signal path of `paths` with an AUX line, through `owner`, as card
/// `card`'s channels below `parent`. Returns how many registered.
pub(crate) fn install<O: DmAuxOwner>(
    card: u64,
    paths: &[Path],
    owner: Arc<O>,
    parent: Option<String>,
) -> usize {
    let mut registered = 0;
    for (link, path) in paths.iter().enumerate() {
        if !dp_signal(path.connector) {
            continue;
        }
        let Some(instance) = path.aux else {
            continue;
        };
        let Ok(link) = u32::try_from(link) else {
            continue;
        };
        let bus = Arc::new(DmAuxBus::new(owner.clone(), Channel::Legacy, instance));
        let aux = Arc::new(DpAux::new(
            crate::drm_i2c::amdgpu_dm_aux_name(link),
            bus,
            false,
        ));
        let key = format!("amdgpu-dm-aux-{card:x}-{link}");
        if crate::drm_dp_helper::register(card, key, aux, parent.clone()).is_some() {
            registered += 1;
        }
    }
    registered
}

/// The APU display's channels (`amdgpu_platform::start`, the APU display
/// bring-up): every DP / eDP / USB-C path of the GPU's VBIOS, through the
/// APU display owner. Reads only the retained VBIOS.
pub(crate) fn install_apu() -> usize {
    let parent = crate::amdgpu::pci_device().and_then(|d| crate::drm_i2c::pci_parent(&d));
    let Some((card, paths)) = crate::amdgpu::with_controller(|gpu| {
        let bios = gpu.vbios.as_ref()?.bytes();
        let paths = crate::amdgpu_dcn_inventory::display_paths(gpu, bios).ok()?;
        Some((gpu.regs.phys.raw(), paths))
    })
    .flatten() else {
        return 0;
    };
    install(card, &paths, Arc::new(ApuDisplay), parent)
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_dm_aux_tests.rs"]
mod tests;
