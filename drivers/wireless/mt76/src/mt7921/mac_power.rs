// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! CONNAC2 probe power sequence. Linux ecd997b0189a:
//! mt7921/pci.c::mt7921_pci_probe and mt792x_dma.c::mt792x_wfsys_reset.
use super::{mac::PowerError, regs::*};

#[derive(Clone, Copy, Debug)]
pub(super) enum Stage {
    FirmwareOwn,
    DriverOwn,
    ResetAssert,
    ResetRelease,
    ResetReady,
    Ready,
}

pub(super) trait Io {
    fn stage(&mut self, _stage: Stage) {}
    /// WFSYS soft-reset chip address for the chip behind this `Io`:
    /// `0x18000140` on CONNAC2, `0x7c000140` on MT7925 (upstream
    /// `mt7921/regs.h:72` vs `mt7925/regs.h:92`). The default is the
    /// CONNAC2 address; CONNAC3 implementations override it, because
    /// on MT7925 the CONNAC2 address routes through L1 to an unrelated
    /// register, not to WFSYS reset.
    fn sw_rst_b(&self) -> u32 {
        MT_WFSYS_SW_RST_B
    }
    fn read(&mut self, address: u32) -> Result<u32, PowerError>;
    fn write(&mut self, address: u32, value: u32) -> Result<(), PowerError>;
    fn delay(&mut self, ms: u64);
    fn poll(&mut self, address: u32, mask: u32, expected: u32, ms: u64)
        -> Result<bool, PowerError>;
}

fn read(io: &mut impl Io, address: u32) -> Result<u32, PowerError> {
    let value = io.read(address)?;
    if value == u32::MAX {
        Err(PowerError::DeviceGone)
    } else {
        Ok(value)
    }
}

fn handshake(io: &mut impl Io, firmware: bool) -> Result<(), PowerError> {
    io.stage(if firmware {
        Stage::FirmwareOwn
    } else {
        Stage::DriverOwn
    });
    let (command, expected) = if firmware {
        (PCIE_LPCR_HOST_SET_OWN, PCIE_LPCR_HOST_OWN_SYNC)
    } else {
        (PCIE_LPCR_HOST_CLR_OWN, 0)
    };
    for _ in 0..DRV_OWN_RETRY_COUNT {
        io.write(MT_CONN_ON_LPCTL, command)?;
        if read(io, MT_CONN_ON_LPCTL)? & PCIE_LPCR_HOST_OWN_SYNC == expected {
            return Ok(());
        }
        if !firmware {
            io.delay(3);
        }
        if io.poll(
            MT_CONN_ON_LPCTL,
            PCIE_LPCR_HOST_OWN_SYNC,
            expected,
            DRV_OWN_POLL_MS,
        )? {
            return Ok(());
        }
    }
    Err(PowerError::Timeout)
}

pub(super) fn take_driver(io: &mut impl Io) -> Result<(), PowerError> {
    handshake(io, false)
}

pub(super) fn give_firmware(io: &mut impl Io) -> Result<(), PowerError> {
    handshake(io, true)
}

fn ownership_cycle(io: &mut impl Io) -> Result<(), PowerError> {
    handshake(io, true)?;
    handshake(io, false)
}

fn reset(io: &mut impl Io) -> Result<(), PowerError> {
    let rst = io.sw_rst_b();
    io.stage(Stage::ResetAssert);
    let value = read(io, rst)?;
    io.write(rst, value & !1)?;
    if read(io, rst)? & 1 != 0 {
        return Err(PowerError::ResetRejected);
    }
    io.delay(50);
    io.stage(Stage::ResetRelease);
    let value = read(io, rst)?;
    io.write(rst, value | 1)?;
    if read(io, rst)? & 1 == 0 {
        return Err(PowerError::ResetRejected);
    }
    io.stage(Stage::ResetReady);
    if !io.poll(rst, 1 << 4, 1 << 4, 500)? {
        return Err(PowerError::ResetTimeout);
    }
    Ok(())
}

/// Caller has parked PCI bus mastering and owns the function exclusively;
/// no live transport or published DMA may exist. No bus-master enable occurs
/// here. Linux requires driver ownership before touching WFSYS reset;
/// parking host DMA does not prove that the radio's register clocks are on.
pub(super) fn initialize(io: &mut impl Io) -> Result<(), PowerError> {
    ownership_cycle(io)?;
    reset_owned(io)
}

/// mt7925_pci_probe enables EMI sleep protection after reading the ASIC
/// revision and before resetting WFSYS. Preserve the other control bits.
pub(super) fn initialize_owned_mt7925(io: &mut impl Io) -> Result<(), PowerError> {
    let emi = read(io, MT_HW_EMI_CTL)?;
    io.write(MT_HW_EMI_CTL, emi | MT_HW_EMI_CTL_SLPPROT_EN)?;
    reset_owned(io)
}

fn reset_owned(io: &mut impl Io) -> Result<(), PowerError> {
    // Linux resets WFSYS before DMA/firmware setup even on the normal probe
    // path. Do not depend on a previous OS having unloaded firmware cleanly.
    reset(io)?;
    // WFSYS reset must not silently invalidate our HIF ownership proof.
    handshake(io, false)?;
    io.write(MT_WFDMA0_HOST_INT_ENA, 0)?;
    io.write(MT_PCIE_MAC_INT_ENABLE, 0)?;
    io.write(MT_MCU2HOST_SW_INT_ENA, 0)?;
    io.stage(Stage::Ready);
    Ok(())
}
