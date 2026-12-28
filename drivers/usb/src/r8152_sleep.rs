// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/net/usb/r8152.c (GPL-2.0-only): rtl8152_system_suspend,
//   rtl8152_system_resume, rtl8152_reset_resume, rtl8152_down, rtl8152_up,
//   rtl8153_down, rtl8153_up, rtl8153b_down, rtl8153b_up, rtl8153c_up,
//   rtl8156_down, rtl8156_up, r8152b_enter_oob, r8152b_exit_oob,
//   r8153_enter_oob, r8153_first_init, r8153_teredo_off, rtl8152_nic_reset,
//   rtl_reset_bmu, rtl_disable, rtl_enable, rtl8152_get_wol, rtl8152_set_wol.
// Linux kernel credits: see LICENSES.md.

//! The RTL8152 family in a system sleep, and its Wake-on-LAN.
//!
//! A chip that sleeps runs "out of band": it receives without a host, so that
//! it can look for the frames that wake the system.

use alloc::boxed::Box;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_drivers_usb_r8152::codec::{RCR_AAP, RCR_AB, RCR_AM, RCR_APM};
use narf_net::nic::{NicControl, WolInfo};

use super::PhyInitOp::*;
use super::{
    apply_phy_init_op, apply_wol, ocp_read_byte, ocp_read_word, read_wol_opts, uses_rx_desc_v2,
    PhyInitCtx, PhyInitOp, RtlControl, RtlVersion, WolOpts, CR_RE, CR_RST, CR_TE, MCU_TYPE_PLA,
    PLA_CR, PLA_RCR, PLA_RMS, RTL_DEVICES,
};
use crate::device::USBDevice;
use crate::usbnet::{self, WAKE_BCAST, WAKE_MAGIC, WAKE_MCAST, WAKE_PHY, WAKE_UCAST};
use crate::xhci::PortSpeed;

const PLA_OOB_CTRL: u16 = 0xe84f;
const NOW_IS_OOB: u8 = 0x80;
const FIFO_EMPTY: u8 = 0x30;
const LINK_LIST_READY: u8 = 0x02;
const DIS_MCU_CLROOB: u8 = 0x01;
const PLA_RXFIFO_CTRL0: u16 = 0xc0a0;
const PLA_RXFIFO_FULL: u16 = 0xc0a2;
const PLA_RXFIFO_CTRL1: u16 = 0xc0a4;
const PLA_RX_FIFO_FULL: u16 = 0xc0a6;
const PLA_RXFIFO_CTRL2: u16 = 0xc0a8;
const PLA_RX_FIFO_EMPTY: u16 = 0xc0aa;
const RXFIFO_FULL_MASK: u16 = 0xfff;
const RXFIFO_THR1_OOB: u32 = 0x0180_0003;
const RXFIFO_THR2_OOB: u16 = 0x4a;
const RXFIFO_THR3_OOB: u16 = 0x5a;
const RXFIFO_THR1_NORMAL: u32 = 0x0008_0002;
const RXFIFO_THR2_NORMAL: u16 = 0xa0;
const RXFIFO_THR3_NORMAL: u16 = 0x110;
const PLA_TXFIFO_CTRL: u16 = 0xe618;
const PLA_TXFIFO_FULL: u16 = 0xe61a;
const TXFIFO_THR_NORMAL2: u32 = 0x0100_0008;
const PLA_SFF_STS_7: u16 = 0xe8de;
const RE_INIT_LL: u16 = 0x8000;
const MCU_BORW_EN: u16 = 0x4000;
const PLA_BDC_CR: u16 = 0xd1a0;
const ALDPS_PROXY_MODE: u16 = 0x0001;
const RCR_ACPT_ALL: u32 = RCR_AAP | RCR_APM | RCR_AM | RCR_AB;
const PLA_MTPS: u16 = 0xe615;
const MTPS_DEFAULT: u8 = 96;
const MTPS_JUMBO: u8 = 192;
const MTPS_8153C: u8 = 160;
const PLA_TEREDO_CFG: u16 = 0xc0bc;
const TEREDO_WAKE_MASK: u16 = 0x7f00;
/// `TEREDO_SEL | TEREDO_RS_EVENT_MASK | OOB_TEREDO_EN`.
const TEREDO_ON: u16 = 0x80ff;
const PLA_TEREDO_WAKE_BASE: u16 = 0xc0c4;
const PLA_TEREDO_TIMER: u16 = 0xd2cc;
const PLA_WDT6_CTRL: u16 = 0xe428;
const WDT6_SET_MODE: u16 = 0x0010;
const PLA_REALWOW_TIMER: u16 = 0xd2e8;
const PLA_MISC_1: u16 = 0xe85a;
const RXDY_GATED_EN: u16 = 0x0008;
const PLA_TCR0: u16 = 0xe610;
const TCR0_TX_EMPTY: u16 = 0x0800;
const TCR0_AUTO_FIFO: u16 = 0x0080;
const PLA_FMC: u16 = 0xc0b4;
const FMC_FCR_MCU_EN: u16 = 0x0001;
const USB_BMU_RESET: u16 = 0xd4b0;
const BMU_RESET_EP_IN: u8 = 0x01;
const BMU_RESET_EP_OUT: u8 = 0x02;
const CDC_ECM_EN: u16 = 0x0008;
const USB_TX_AGG: u16 = 0xd40a;
const TX_AGG_MAX_THRESHOLD: u8 = 3;
const USB_RX_BUF_TH: u16 = 0xd40c;
const RX_THR_HIGH: u32 = 0x7a12_0180;
const RX_THR_B: u32 = 0x0001_0001;
const RX_THR_8156: u32 = 0x0060_0400;
const USB_TX_DMA: u16 = 0xd434;
/// `TEST_MODE_DISABLE | TX_SIZE_ADJUST1`.
const TX_DMA_8152: u32 = 0x0101;
const USB_UPT_RXDMA_OWN: u16 = 0xd437;
/// `OWN_UPDATE | OWN_CLEAR`.
const RXDMA_OWN_TAKEN: u8 = 3;
const USB_SSPHYLINK1: u16 = 0xb426;
const DELAY_PHY_PWR_CHG: u16 = 0x0002;
/// `RG_PWRDN_EN | ALL_SPEED_OFF`.
const SPEED_OPTION_OFF: u16 = 0x0300;

/// `WAKE_ANY`.
const WAKE_ANY: u32 = WAKE_PHY | WAKE_MAGIC | WAKE_UCAST | WAKE_BCAST | WAKE_MCAST;

/// One step of the way into the sleep, or out of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Do(PhyInitOp),
    /// `wait_oob_link_list_ready`.
    LinkListReady,
    /// The two waits of `rtl_disable`.
    FifosEmpty,
    /// The wait of `rtl8152_nic_reset`.
    ResetDone,
    /// `msleep(20)` of `r8152_aldps_en`.
    Pause,
}

impl From<PhyInitOp> for Step {
    fn from(op: PhyInitOp) -> Self {
        Self::Do(op)
    }
}

/// The functions that Linux has for a chip version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    R8152,
    R8153,
    R8153B,
    R8153C,
    R8156,
    /// The RTL8157 and RTL8159, which differ from the RTL8156 in a few steps.
    R8157,
}

fn family(version: RtlVersion) -> Option<Family> {
    Some(match version {
        RtlVersion::Ver01 | RtlVersion::Ver02 | RtlVersion::Ver07 => Family::R8152,
        RtlVersion::Ver03 | RtlVersion::Ver04 | RtlVersion::Ver05 | RtlVersion::Ver06 => {
            Family::R8153
        }
        RtlVersion::Ver08 | RtlVersion::Ver09 => Family::R8153B,
        RtlVersion::Ver14 => Family::R8153C,
        RtlVersion::Test01
        | RtlVersion::Ver10
        | RtlVersion::Ver11
        | RtlVersion::Ver12
        | RtlVersion::Ver13
        | RtlVersion::Ver15 => Family::R8156,
        RtlVersion::Ver16 | RtlVersion::Ver17 => Family::R8157,
        RtlVersion::Unknown => return None,
    })
}

/// The steps for a chip.
struct Steps {
    version: RtlVersion,
    family: Family,
    all: Vec<Step>,
}

impl Steps {
    fn new(version: RtlVersion) -> Option<Self> {
        family(version).map(|family| Self {
            version,
            family,
            all: Vec::new(),
        })
    }

    fn add<S: Into<Step>>(&mut self, steps: impl IntoIterator<Item = S>) {
        self.all.extend(steps.into_iter().map(Into::into));
    }

    fn write_dword(&mut self, addr: u16, value: u32) {
        self.add([PlaDwordW0W1 {
            addr,
            clear: u32::MAX,
            set: value,
        }]);
    }

    /// `r8152_aldps_en` and `r8153_aldps_en`.
    fn aldps(&mut self, on: bool) {
        match (self.family, on) {
            (Family::R8152, on) => {
                let value = if on {
                    super::ALDPS_CFG_8152_ENABLE
                } else {
                    super::ALDPS_CFG_8152_DISABLE
                };
                let addr = super::OCP_ALDPS_CONFIG;
                self.add([OcpRegWrite { addr, value }]);
                if !on {
                    self.add([Step::Pause]);
                }
            }
            (_, true) => self.add([OcpRegSetBits {
                addr: super::OCP_POWER_CFG,
                bits: super::POWER_CFG_EN_ALDPS,
            }]),
            (_, false) => self.add([AldpsDisable]),
        }
    }

    /// `r8153_u1u2en` and `r8153b_u1u2en`.
    fn u1u2(&mut self, on: bool) {
        if self.family == Family::R8153 {
            let value = if on { u32::MAX } else { 0 };
            let addr = super::USB_TOLERANCE;
            self.add([addr, addr + 4].map(|addr| UsbDwordWrite { addr, value }));
        } else {
            let (addr, bits) = (super::USB_LPM_CONFIG, super::LPM_U1U2_EN);
            self.add([if on {
                UsbWordSetBits { addr, bits }
            } else {
                UsbWordClrBits { addr, bits }
            }]);
        }
    }

    /// `r8153_u2p3en`, which the newest chips do without.
    fn u2p3(&mut self, on: bool) {
        if self.family == Family::R8157 {
            return;
        }
        let (addr, bits) = (super::USB_U2P3_CTRL, super::U2P3_ENABLE);
        self.add([if on {
            UsbWordSetBits { addr, bits }
        } else {
            UsbWordClrBits { addr, bits }
        }]);
    }

    /// The power is not to be cut in the sleep.
    fn no_power_cut(&mut self) {
        let (addr, bits, status, event) = match self.family {
            Family::R8152 => (
                super::USB_UPS_CTRL,
                super::POWER_CUT,
                super::USB_PM_CTRL_STATUS,
                super::RESUME_INDICATE,
            ),
            Family::R8153 => (
                super::USB_POWER_CUT,
                super::PWR_EN | super::PHASE2_EN,
                super::USB_MISC_0,
                super::PCUT_STATUS,
            ),
            _ => (
                super::USB_POWER_CUT,
                super::PWR_EN,
                super::USB_MISC_0,
                super::PCUT_STATUS,
            ),
        };
        self.add([
            UsbWordClrBits { addr, bits },
            UsbWordClrBits {
                addr: status,
                bits: event,
            },
        ]);
    }

    /// `rxdy_gated_en`.
    fn gate_receiver(&mut self, on: bool) {
        let (addr, bits) = (PLA_MISC_1, RXDY_GATED_EN);
        self.add([if on {
            PlaWordSetBits { addr, bits }
        } else {
            PlaWordClrBits { addr, bits }
        }]);
    }

    /// `rtl_reset_bmu`.
    fn reset_bmu(&mut self) {
        let (addr, bits) = (USB_BMU_RESET, BMU_RESET_EP_IN | BMU_RESET_EP_OUT);
        self.add([UsbByteClrBits { addr, bits }, UsbByteSetBits { addr, bits }]);
    }

    /// `rtl8152_nic_reset`.
    fn reset(&mut self) {
        match self.version {
            RtlVersion::Test01 | RtlVersion::Ver10 | RtlVersion::Ver11 => self.add([
                PlaByteClrBits {
                    addr: PLA_CR,
                    bits: CR_TE,
                },
                UsbByteClrBits {
                    addr: USB_BMU_RESET,
                    bits: BMU_RESET_EP_IN,
                },
                UsbWordSetBits {
                    addr: super::USB_USB_CTRL,
                    bits: CDC_ECM_EN,
                },
                PlaByteClrBits {
                    addr: PLA_CR,
                    bits: CR_RE,
                },
                UsbByteSetBits {
                    addr: USB_BMU_RESET,
                    bits: BMU_RESET_EP_IN,
                },
                UsbWordClrBits {
                    addr: super::USB_USB_CTRL,
                    bits: CDC_ECM_EN,
                },
            ]),
            _ if self.family == Family::R8157 => self.add([PlaByteClrBits {
                addr: PLA_CR,
                bits: CR_RE | CR_TE,
            }]),
            _ => self.add([
                Step::Do(PlaByteWrite {
                    addr: PLA_CR,
                    value: CR_RST,
                }),
                Step::ResetDone,
            ]),
        }
    }

    /// `rtl_disable`.
    fn disable(&mut self) {
        self.accept_nothing();
        self.gate_receiver(true);
        self.add([Step::FifosEmpty]);
        self.reset();
    }

    fn accept_nothing(&mut self) {
        self.add([PlaDwordW0W1 {
            addr: PLA_RCR,
            clear: RCR_ACPT_ALL,
            set: 0,
        }]);
    }

    fn in_band(&mut self) {
        self.add([PlaByteClrBits {
            addr: PLA_OOB_CTRL,
            bits: NOW_IS_OOB,
        }]);
    }

    /// Have the chip set up its list of buffers again.
    fn renew_link_list(&mut self) {
        self.add([
            Step::LinkListReady,
            Step::Do(PlaWordSetBits {
                addr: PLA_SFF_STS_7,
                bits: RE_INIT_LL,
            }),
            Step::LinkListReady,
        ]);
    }

    /// `rtl_rx_vlan_en(tp, true)`.
    fn vlan(&mut self) {
        let (addr, bits) = super::rx_vlan_enable(self.version);
        self.add([PlaWordSetBits { addr, bits }]);
    }

    /// `r8153_teredo_off`.
    fn teredo_off(&mut self) {
        let addr = PLA_TEREDO_CFG;
        self.add([
            if matches!(self.family, Family::R8152 | Family::R8153) {
                PlaWordClrBits {
                    addr,
                    bits: TEREDO_ON,
                }
            } else {
                PlaByteWrite { addr, value: 0xff }
            },
            PlaWordWrite {
                addr: PLA_WDT6_CTRL,
                value: WDT6_SET_MODE,
            },
            PlaWordWrite {
                addr: PLA_REALWOW_TIMER,
                value: 0,
            },
        ]);
        self.write_dword(PLA_TEREDO_TIMER, 0);
    }

    /// `r8152b_enter_oob` and `r8153_enter_oob`.
    fn enter_oob(&mut self) {
        self.in_band();
        self.write_dword(PLA_RXFIFO_CTRL0, RXFIFO_THR1_OOB);
        if self.family == Family::R8152 {
            self.write_dword(PLA_RXFIFO_CTRL1, u32::from(RXFIFO_THR2_OOB));
            self.write_dword(PLA_RXFIFO_CTRL2, u32::from(RXFIFO_THR3_OOB));
        } else {
            self.add([
                PlaWordWrite {
                    addr: PLA_RXFIFO_CTRL1,
                    value: RXFIFO_THR2_OOB,
                },
                PlaWordWrite {
                    addr: PLA_RXFIFO_CTRL2,
                    value: RXFIFO_THR3_OOB,
                },
            ]);
        }
        self.disable();
        if self.family != Family::R8152 {
            self.reset_bmu();
        }
        self.renew_link_list();
        self.add([PlaWordWrite {
            addr: PLA_RMS,
            value: RMS_1500,
        }]);
        if self.family != Family::R8152 {
            self.add([
                PlaByteWrite {
                    addr: PLA_MTPS,
                    value: MTPS_DEFAULT,
                },
                if self.family == Family::R8153 {
                    PlaWordClrBits {
                        addr: PLA_TEREDO_CFG,
                        bits: TEREDO_WAKE_MASK,
                    }
                } else {
                    CLEAR_TEREDO_WAKE
                },
            ]);
        }
        self.vlan();
        self.add([
            PlaWordSetBits {
                addr: PLA_BDC_CR,
                bits: ALDPS_PROXY_MODE,
            },
            PlaByteSetBits {
                addr: PLA_OOB_CTRL,
                bits: NOW_IS_OOB | DIS_MCU_CLROOB,
            },
        ]);
        if self.family != Family::R8152 {
            self.borrow_buffers();
        }
        self.receive_out_of_band();
    }

    fn borrow_buffers(&mut self) {
        self.add([PlaWordSetBits {
            addr: PLA_SFF_STS_7,
            bits: MCU_BORW_EN,
        }]);
    }

    fn receive_out_of_band(&mut self) {
        self.gate_receiver(false);
        self.add([PlaDwordW0W1 {
            addr: PLA_RCR,
            clear: 0,
            set: RCR_APM | RCR_AM | RCR_AB,
        }]);
    }

    /// The part of `rtl8156_down` that stands for `r8153_enter_oob`.
    fn enter_oob_8156(&mut self) {
        self.in_band();
        self.add([
            PlaWordWrite {
                addr: PLA_RXFIFO_FULL,
                value: 64 / 16,
            },
            PlaWordWrite {
                addr: PLA_RX_FIFO_FULL,
                value: 1024 / 16,
            },
            PlaWordWrite {
                addr: PLA_RX_FIFO_EMPTY,
                value: 4096 / 16,
            },
        ]);
        self.disable();
        self.reset_bmu();
        self.add([
            PlaWordWrite {
                addr: PLA_RMS,
                value: RMS_1500,
            },
            PlaByteWrite {
                addr: PLA_MTPS,
                value: MTPS_DEFAULT,
            },
            CLEAR_TEREDO_WAKE,
            PlaByteSetBits {
                addr: PLA_OOB_CTRL,
                bits: NOW_IS_OOB,
            },
        ]);
        self.borrow_buffers();
        self.vlan();
        self.receive_out_of_band();
    }

    /// The part that `r8152b_exit_oob`, `r8153_first_init`, `rtl8153c_up` and
    /// `rtl8156_up` share.
    fn leave_oob(&mut self) {
        self.gate_receiver(true);
        self.teredo_off();
        self.accept_nothing();
        if self.family == Family::R8152 {
            self.add([
                PlaByteWrite {
                    addr: super::PLA_CRWECR,
                    value: super::CRWECR_NORMAL,
                },
                PlaByteWrite {
                    addr: PLA_CR,
                    value: 0,
                },
            ]);
        } else {
            self.reset();
            self.reset_bmu();
        }
        self.in_band();
        if self.family == Family::R8157 {
            self.add([PlaWordClrBits {
                addr: super::PLA_RCR1,
                bits: 1 << 3,
            }]);
        }
        self.add([PlaWordClrBits {
            addr: PLA_SFF_STS_7,
            bits: MCU_BORW_EN,
        }]);
        if !matches!(self.family, Family::R8156 | Family::R8157) {
            self.renew_link_list();
        }
    }

    /// The rest of `r8152b_exit_oob`.
    fn fifos_8152(&mut self, speed: PortSpeed) {
        self.reset();
        self.write_dword(PLA_RXFIFO_CTRL0, RXFIFO_THR1_NORMAL);
        let (near_full, near_empty) = if matches!(speed, PortSpeed::Full | PortSpeed::Low) {
            (0x60, 0x78)
        } else {
            (0x38, 0x48)
        };
        self.write_dword(PLA_RXFIFO_CTRL1, near_full);
        self.write_dword(PLA_RXFIFO_CTRL2, near_empty);
        self.write_dword(PLA_TXFIFO_CTRL, TXFIFO_THR_NORMAL2);
        self.add([
            UsbByteWrite {
                addr: USB_TX_AGG,
                value: TX_AGG_MAX_THRESHOLD,
            },
            UsbDwordWrite {
                addr: USB_RX_BUF_TH,
                value: RX_THR_HIGH,
            },
            UsbDwordWrite {
                addr: USB_TX_DMA,
                value: TX_DMA_8152,
            },
        ]);
        self.vlan();
        self.add([
            PlaWordWrite {
                addr: PLA_RMS,
                value: RMS_1500,
            },
            PlaWordSetBits {
                addr: PLA_TCR0,
                bits: TCR0_AUTO_FIFO,
            },
        ]);
    }

    fn largest_frame(&mut self, rms: u16, mtps: u8) {
        self.add([
            PlaWordWrite {
                addr: PLA_RMS,
                value: rms,
            },
            PlaByteWrite {
                addr: PLA_MTPS,
                value: mtps,
            },
        ]);
    }

    /// The rest of `r8153_first_init`.
    fn fifos_8153(&mut self, rms: u16) {
        self.vlan();
        self.largest_frame(rms, MTPS_JUMBO);
        self.add([PlaWordSetBits {
            addr: PLA_TCR0,
            bits: TCR0_AUTO_FIFO,
        }]);
        self.reset();
        self.write_dword(PLA_RXFIFO_CTRL0, RXFIFO_THR1_NORMAL);
        self.add(RX_FIFOS_8153);
        self.write_dword(PLA_TXFIFO_CTRL, TXFIFO_THR_NORMAL2);
    }

    /// The middle of `rtl8153c_up`.
    fn fifos_8153c(&mut self, rms: u16) {
        self.vlan();
        self.largest_frame(rms, MTPS_8153C);
        // One that holds a jumbo frame needs a lower mark.
        let jumbo = u32::from(rms) >= super::mtu_to_rms(8000);
        self.add([
            PlaWordWrite {
                addr: PLA_TXFIFO_CTRL,
                value: 512 / 64,
            },
            PlaWordWrite {
                addr: PLA_TXFIFO_FULL,
                value: if jumbo { 900 / 8 } else { 2048 / 8 },
            },
        ]);
        self.reset();
        self.add([
            PlaByteWrite {
                addr: PLA_RXFIFO_CTRL0,
                value: 0x02,
            },
            PlaByteWrite {
                addr: PLA_RXFIFO_FULL,
                value: 0x08,
            },
        ]);
        self.add(RX_FIFOS_8153);
        self.add([
            UsbDwordWrite {
                addr: USB_RX_BUF_TH,
                value: RX_THR_B,
            },
            PlaByteWrite {
                addr: super::PLA_CRWECR,
                value: super::CRWECR_CONFIG,
            },
            PlaWordSetBits {
                addr: super::PLA_CONFIG34,
                bits: 1 << 8,
            },
            PlaByteWrite {
                addr: super::PLA_CRWECR,
                value: super::CRWECR_NORMAL,
            },
        ]);
    }

    /// The middle of `rtl8156_up`.
    fn fifos_8156(&mut self, rms: u16) {
        self.vlan();
        self.largest_frame(rms, MTPS_JUMBO);
        let descriptor = if uses_rx_desc_v2(self.version) { 16 } else { 8 };
        let whole = |bytes: u32| bytes.next_multiple_of(1024);
        let frame = whole(u32::from(rms));
        let words = |bytes: u32| (bytes / 16) as u16;
        self.add([
            // `r8156_fc_parameter`.
            PlaWordWrite {
                addr: PLA_RX_FIFO_FULL,
                value: words(frame + 6 * 1024),
            },
            PlaWordWrite {
                addr: PLA_RX_FIFO_EMPTY,
                value: words(frame + 14 * 1024),
            },
            PlaWordWrite {
                addr: PLA_TXFIFO_CTRL,
                value: 512 / 64,
            },
            PlaWordWrite {
                addr: PLA_TXFIFO_FULL,
                value: words(whole(u32::from(rms) + descriptor)),
            },
        ]);
        if matches!(
            self.version,
            RtlVersion::Test01 | RtlVersion::Ver10 | RtlVersion::Ver11
        ) {
            self.add([UsbByteSetBits {
                addr: super::USB_BMU_CONFIG,
                bits: super::ACT_ODMA,
            }]);
        }
        self.add([
            PlaWordClrBits {
                addr: PLA_RXFIFO_FULL,
                bits: RXFIFO_FULL_MASK,
            },
            PlaWordSetBits {
                addr: PLA_RXFIFO_FULL,
                bits: 0x08,
            },
        ]);
    }

    /// `PLA_MCU_SPDWN_EN`: the controller of the chip may slow down.
    fn slow_down(&mut self, on: bool) {
        let (addr, bits) = (super::PLA_MAC_PWR_CTRL3, super::PLA_MCU_SPDWN_EN);
        self.add([if on {
            PlaWordSetBits { addr, bits }
        } else {
            PlaWordClrBits { addr, bits }
        }]);
    }
}

/// `RTL8152_RMS`: a frame of the usual MTU with a VLAN tag and its checksum.
const RMS_1500: u16 = 1522;
/// "Clear teredo wake event."
const CLEAR_TEREDO_WAKE: PhyInitOp = PlaWordWrite {
    addr: PLA_TEREDO_WAKE_BASE,
    value: 0x00ff,
};
const RX_FIFOS_8153: [PhyInitOp; 2] = [
    PlaWordWrite {
        addr: PLA_RXFIFO_CTRL1,
        value: RXFIFO_THR2_NORMAL,
    },
    PlaWordWrite {
        addr: PLA_RXFIFO_CTRL2,
        value: RXFIFO_THR3_NORMAL,
    },
];

/// `rtl_ops.down`: into the sleep.
fn down(version: RtlVersion) -> Vec<Step> {
    let Some(mut steps) = Steps::new(version) else {
        return Vec::new();
    };
    match steps.family {
        Family::R8152 => {}
        Family::R8153 => {
            steps.add([PlaByteClrBits {
                addr: super::PLA_CONFIG6,
                bits: super::CONFIG6_LANWAKE_CLR_EN,
            }]);
            steps.u1u2(false);
            steps.u2p3(false);
        }
        _ => {
            steps.slow_down(true);
            steps.u1u2(false);
            steps.u2p3(false);
        }
    }
    if steps.family != Family::R8157 {
        steps.no_power_cut();
    }
    steps.aldps(false);
    match steps.family {
        Family::R8156 | Family::R8157 => steps.enter_oob_8156(),
        _ => steps.enter_oob(),
    }
    steps.aldps(true);
    steps.all
}

/// `rtl_ops.up`: out of the sleep, for frames of up to `rms` bytes.
fn up(version: RtlVersion, speed: PortSpeed, rms: u16) -> Vec<Step> {
    let Some(mut steps) = Steps::new(version) else {
        return Vec::new();
    };
    let family = steps.family;
    let fast = matches!(speed, PortSpeed::Super | PortSpeed::SuperPlus);
    if family != Family::R8152 {
        steps.u1u2(false);
        steps.u2p3(false);
    }
    steps.aldps(false);
    steps.leave_oob();
    match family {
        Family::R8152 => {
            steps.fifos_8152(speed);
            steps.aldps(true);
        }
        Family::R8153 => {
            steps.fifos_8153(rms);
            steps.add([
                PlaByteSetBits {
                    addr: super::PLA_CONFIG6,
                    bits: super::CONFIG6_LANWAKE_CLR_EN,
                },
                PlaByteClrBits {
                    addr: super::PLA_LWAKE_CTRL_REG,
                    bits: super::LWAKE_LANWAKE_PIN,
                },
                UsbWordClrBits {
                    addr: USB_SSPHYLINK1,
                    bits: DELAY_PHY_PWR_CHG,
                },
            ]);
            steps.aldps(true);
            if !matches!(version, RtlVersion::Ver03 | RtlVersion::Ver04) {
                steps.u2p3(true);
            }
            steps.u1u2(true);
        }
        Family::R8153B => {
            steps.fifos_8153(rms);
            steps.add([UsbDwordWrite {
                addr: USB_RX_BUF_TH,
                value: RX_THR_B,
            }]);
            steps.slow_down(false);
            steps.aldps(true);
            if fast {
                steps.u1u2(true);
            }
        }
        Family::R8153C => {
            steps.fifos_8153c(rms);
            steps.slow_down(false);
            steps.aldps(true);
            steps.u1u2(true);
        }
        Family::R8156 | Family::R8157 => {
            steps.fifos_8156(rms);
            steps.slow_down(false);
            if family == Family::R8156 {
                steps.add([UsbWordClrBits {
                    addr: super::USB_SPEED_OPTION,
                    bits: SPEED_OPTION_OFF,
                }]);
            }
            steps.add([UsbDwordWrite {
                addr: USB_RX_BUF_TH,
                value: RX_THR_8156,
            }]);
            steps.aldps(true);
            steps.u2p3(true);
            if fast && family == Family::R8156 {
                steps.u1u2(true);
            }
        }
    }
    steps.all
}

/// The end of `rtl_enable`, once the receiver and the transmitter are on.
fn open(version: RtlVersion) -> Vec<Step> {
    let Some(mut steps) = Steps::new(version) else {
        return Vec::new();
    };
    // `r8152b_reset_packet_filter`.
    let (addr, bits) = (PLA_FMC, FMC_FCR_MCU_EN);
    steps.add([PlaWordClrBits { addr, bits }, PlaWordSetBits { addr, bits }]);
    if !matches!(steps.family, Family::R8152 | Family::R8153) {
        steps.add([UsbByteWrite {
            addr: USB_UPT_RXDMA_OWN,
            value: RXDMA_OWN_TAKEN,
        }]);
    }
    steps.gate_receiver(false);
    steps.all
}

/// How often a wait looks, a millisecond apart. Linux goes on after it too.
const LOOKS: usize = 1_000;

async fn run(dev: &USBDevice, version: RtlVersion, steps: Vec<Step>) -> Result<(), ()> {
    let mut ctx = PhyInitCtx::new(version, None);
    for step in steps {
        match step {
            Step::Do(op) => apply_phy_init_op(dev, &mut ctx, op).await?,
            Step::LinkListReady => {
                wait_byte(dev, PLA_OOB_CTRL, |b| b & LINK_LIST_READY != 0).await?;
            }
            Step::ResetDone => wait_byte(dev, PLA_CR, |b| b & CR_RST == 0).await?,
            Step::FifosEmpty => {
                wait_byte(dev, PLA_OOB_CTRL, |b| b & FIFO_EMPTY == FIFO_EMPTY).await?;
                for _ in 0..LOOKS {
                    if ocp_read_word(dev, MCU_TYPE_PLA, PLA_TCR0).await? & TCR0_TX_EMPTY != 0 {
                        break;
                    }
                    narf_time::sleep_ms(1).await;
                }
            }
            Step::Pause => narf_time::sleep_ms(20).await,
        }
    }
    Ok(())
}

async fn wait_byte(dev: &USBDevice, addr: u16, ready: fn(u8) -> bool) -> Result<(), ()> {
    for _ in 0..LOOKS {
        if ready(ocp_read_byte(dev, MCU_TYPE_PLA, addr).await?) {
            break;
        }
        narf_time::sleep_ms(1).await;
    }
    Ok(())
}

/// The driver's own part of a sleep.
#[derive(Debug)]
pub(super) struct Sleep {
    pub idx: usize,
}

impl Sleep {
    /// The version, the largest frame and the Wake-on-LAN of the chip, with its
    /// link down from now on.
    fn restarted(&self) -> Option<(RtlVersion, u16, WolOpts)> {
        let (name, found) = {
            let mut g = RTL_DEVICES.lock();
            let rec = g.get_mut(self.idx).filter(|rec| !rec.detached)?;
            rec.link_byte = 0xff;
            rec.pending_rms = None;
            let rms = super::mtu_to_rms(rec.mtu) as u16;
            (rec.iface_name.clone(), (rec.version, rms, rec.wol_opts))
        };
        narf_net::iface::set_link_metadata(&name, false, None, None);
        Some(found)
    }

    async fn start(&self, device: &USBDevice, reset: bool) -> Result<(), ()> {
        let (version, rms, wol) = self.restarted().ok_or(())?;
        if reset {
            // `rtl_ops.init` and `hw_phy_work`.
            super::init_chip(device).await?;
        }
        run(device, version, up(version, device.speed(), rms)).await?;
        // "wol setting is changed"
        if read_wol_opts(device).await != wol {
            apply_wol(device, wol).await?;
        }
        super::enable_datapath(device, version, rms).await?;
        run(device, version, open(version)).await
    }
}

#[async_trait]
impl usbnet::Chip for Sleep {
    async fn restart(&self, device: &USBDevice, config: &[u8]) -> bool {
        super::set_endpoints(device, config).await.is_ok()
    }

    /// `rtl8152_system_suspend`.
    async fn suspend(&self, device: &USBDevice) {
        // The chip has to hear of the sleep, so its port wakes first.
        if super::resume_parked(self.idx).await.is_err() {
            return;
        }
        let version = {
            let g = RTL_DEVICES.lock();
            g.get(self.idx).map(|rec| rec.version)
        };
        if let Some(version) = version {
            // One that does not answer is started again all the same.
            let _ = run(device, version, down(version)).await;
        }
    }

    /// `rtl8152_system_resume`, or `rtl8152_reset_resume`.
    async fn resume(&self, device: &USBDevice, reset: bool) {
        if self.start(device, reset).await.is_err() && !reset {
            // It may have lost its power without the bus having seen it.
            let _ = self.start(device, true).await;
        }
    }
}

fn wake_bits(opts: WolOpts) -> u32 {
    let or = |on, bit| if on { bit } else { 0 };
    or(opts.phy, WAKE_PHY)
        | or(opts.unicast, WAKE_UCAST)
        | or(opts.broadcast, WAKE_BCAST)
        | or(opts.multicast, WAKE_MCAST)
        | or(opts.magic, WAKE_MAGIC)
}

fn wol_opts(bits: u32) -> WolOpts {
    WolOpts {
        phy: bits & WAKE_PHY != 0,
        unicast: bits & WAKE_UCAST != 0,
        broadcast: bits & WAKE_BCAST != 0,
        multicast: bits & WAKE_MCAST != 0,
        magic: bits & WAKE_MAGIC != 0,
    }
}

impl RtlControl {
    fn place(&self) -> Option<(u8, u8, WolOpts)> {
        let g = RTL_DEVICES.lock();
        let rec = g.get(self.idx).filter(|rec| !rec.detached)?;
        Some((rec.controller, rec.slot_id, rec.wol_opts))
    }
}

impl NicControl for RtlControl {
    fn channels_supported(&self) -> bool {
        false
    }

    fn rss_supported(&self) -> bool {
        false
    }

    /// `rtl8152_get_wol`.
    fn wol(&self) -> Result<WolInfo, i32> {
        let (controller, slot, opts) = self.place().ok_or(super::ENODEV)?;
        if !usbnet::can_wakeup(controller, slot) {
            return Ok(WolInfo::default());
        }
        Ok(WolInfo {
            supported: WAKE_ANY,
            wolopts: wake_bits(opts),
            sopass: [0; 6],
        })
    }

    /// `rtl8152_set_wol`.
    fn set_wol(&self, wol: WolInfo) -> Result<(), i32> {
        const EIO: i32 = 5;
        const EINVAL: i32 = 22;
        const EOPNOTSUPP: i32 = 95;
        let (controller, slot, _) = self.place().ok_or(super::ENODEV)?;
        if !usbnet::can_wakeup(controller, slot) {
            return Err(EOPNOTSUPP);
        }
        if wol.wolopts & !WAKE_ANY != 0 {
            return Err(EINVAL);
        }
        let opts = wol_opts(wol.wolopts);
        let adapter = usbnet::of(controller, slot).ok_or(super::ENODEV)?;
        let done = adapter.run(async {
            super::resume_parked(self.idx).await?;
            apply_wol(adapter.device(), opts).await
        });
        done.ok_or(super::ENODEV)?.map_err(|()| EIO)?;
        if let Some(rec) = RTL_DEVICES.lock().get_mut(self.idx) {
            rec.wol_opts = opts;
        }
        usbnet::set_wakeup_enable(controller, slot, wol.wolopts != 0);
        Ok(())
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The last step in `steps` for which `find` has a value.
    fn last<T>(steps: &[Step], find: impl Fn(PhyInitOp) -> Option<T>) -> Option<T> {
        steps.iter().rev().find_map(|step| match step {
            Step::Do(op) => find(*op),
            _ => None,
        })
    }

    /// Whether the chip is out of band after `steps`.
    fn out_of_band(steps: &[Step]) -> Option<bool> {
        last(steps, |op| match op {
            PlaByteSetBits { addr, bits } if addr == PLA_OOB_CTRL => Some(bits & NOW_IS_OOB != 0),
            PlaByteClrBits { addr, bits } if addr == PLA_OOB_CTRL => Some(bits & NOW_IS_OOB == 0),
            _ => None,
        })
    }

    fn receiver_gated(steps: &[Step]) -> Option<bool> {
        last(steps, |op| match op {
            PlaWordSetBits { addr, .. } if addr == PLA_MISC_1 => Some(true),
            PlaWordClrBits { addr, .. } if addr == PLA_MISC_1 => Some(false),
            _ => None,
        })
    }

    const KNOWN: [RtlVersion; 18] = [
        RtlVersion::Ver01,
        RtlVersion::Ver02,
        RtlVersion::Ver03,
        RtlVersion::Ver04,
        RtlVersion::Ver05,
        RtlVersion::Ver06,
        RtlVersion::Ver07,
        RtlVersion::Ver08,
        RtlVersion::Ver09,
        RtlVersion::Test01,
        RtlVersion::Ver10,
        RtlVersion::Ver11,
        RtlVersion::Ver12,
        RtlVersion::Ver13,
        RtlVersion::Ver14,
        RtlVersion::Ver15,
        RtlVersion::Ver16,
        RtlVersion::Ver17,
    ];

    /// Every chip sleeps out of band with a receiver that takes the frames that
    /// can wake it, and is in band again after the resume.
    fn smoke_r8152_sleeps_out_of_band() -> TestResult {
        let wake = PlaDwordW0W1 {
            addr: PLA_RCR,
            clear: 0,
            set: RCR_APM | RCR_AM | RCR_AB,
        };
        for version in KNOWN {
            let asleep = down(version);
            if out_of_band(&asleep) != Some(true) || receiver_gated(&asleep) != Some(false) {
                return TestResult::Fail("a chip does not sleep out of band");
            }
            // The filters open last, but for the power saving of the PHY.
            if asleep[asleep.len() - 2] != Step::Do(wake) {
                return TestResult::Fail("the receiver does not take what can wake it");
            }
            let mut awake = up(version, PortSpeed::Super, RMS_1500);
            if out_of_band(&awake) != Some(false) {
                return TestResult::Fail("a chip stays out of band");
            }
            awake.extend(open(version));
            if receiver_gated(&awake) != Some(false) {
                return TestResult::Fail("the receiver stays gated");
            }
        }
        if !down(RtlVersion::Unknown).is_empty() {
            return TestResult::Fail("a chip that is not known was programmed");
        }
        TestResult::Pass
    }

    /// The marks of the RTL8156's buffers follow the largest frame.
    fn smoke_r8152_resume_keeps_the_mtu() -> TestResult {
        for (mtu, full) in [
            (1500, (2048 + 6 * 1024) / 16),
            (9000, (9216 + 6 * 1024) / 16),
        ] {
            let rms = super::super::mtu_to_rms(mtu) as u16;
            let steps = up(RtlVersion::Ver13, PortSpeed::Super, rms);
            let word = |at: u16| {
                last(&steps, |op| match op {
                    PlaWordWrite { addr, value } if addr == at => Some(value),
                    _ => None,
                })
            };
            if word(PLA_RMS) != Some(rms) || word(PLA_RX_FIFO_FULL) != Some(full) {
                return TestResult::Fail("the resume forgot the MTU");
            }
        }
        TestResult::Pass
    }

    fn smoke_r8152_wol_bits() -> TestResult {
        for bit in [WAKE_PHY, WAKE_UCAST, WAKE_MCAST, WAKE_BCAST, WAKE_MAGIC] {
            if wake_bits(wol_opts(bit)) != bit {
                return TestResult::Fail("an option of Wake-on-LAN became another");
            }
        }
        TestResult::Pass
    }

    kernel_test_in!("drivers/usb/r8152", smoke_r8152_sleeps_out_of_band);
    kernel_test_in!("drivers/usb/r8152", smoke_r8152_resume_keeps_the_mtu);
    kernel_test_in!("drivers/usb/r8152", smoke_r8152_wol_bits);
}
