// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2007 Oliver Neukum
// Copyright (c) 2007 Greg Kroah-Hartman <gregkh@suse.de>
// Linux sources for portions of this file:
// - drivers/usb/core/quirks.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc6/drivers/usb/core/quirks.c
//   Original authors: Oliver Neukum, Greg Kroah-Hartman and the
//   contributors of each entry
// Modified for NARF: the usb_device_id tables as (idVendor, idProduct,
// flags) rows, comments kept. Attribution updated 2026-12-08.

//! usbcore's static quirk tables (drivers/usb/core/quirks.c), in the
//! kernel's order. Matching and the flag bits live in [`crate::usb_quirks`].

use crate::usb_quirks::flags::*;

/// `usb_quirk_list`: device quirks, matched on idVendor / idProduct
/// (`USB_DEVICE`) right after the device descriptor is read.
#[rustfmt::skip]
pub(crate) static USB_QUIRK_LIST: &[(u16, u16, u32)] = &[
    // CBM - Flash disk
    (0x0204, 0x6025, RESET_RESUME),
    // WORLDE Controller KS49 or Prodipe MIDI 49C USB controller
    (0x0218, 0x0201, CONFIG_INTF_STRINGS),
    // WORLDE easy key (easykey.25) MIDI controller
    (0x0218, 0x0401, CONFIG_INTF_STRINGS),
    // HP 5300/5370C scanner
    (0x03f0, 0x0701, STRING_FETCH_255),
    // HP v222w 16GB Mini USB Drive
    (0x03f0, 0x3f40, DELAY_INIT),
    // Huawei 4G LTE module ME906S
    (0x03f0, 0xa31d, DISCONNECT_SUSPEND),
    // Creative SB Audigy 2 NX
    (0x041e, 0x3020, RESET_RESUME),
    // USB3503
    (0x0424, 0x3503, RESET_RESUME),
    // Microsoft Wireless Laser Mouse 6000 Receiver
    (0x045e, 0x00e1, RESET_RESUME),
    // Microsoft LifeCam-VX700 v2.0
    (0x045e, 0x0770, RESET_RESUME),
    // Microsoft Surface Dock Ethernet (RTL8153 GigE)
    (0x045e, 0x07c6, NO_LPM),
    // Cherry Stream G230 2.0 (G85-231) and 3.0 (G85-232)
    (0x046a, 0x0023, RESET_RESUME),
    // Logitech HD Webcam C270
    (0x046d, 0x0825, RESET_RESUME | NO_LPM),
    // Logitech HD Pro Webcams C920, C920-C, C922, C925e and C930e
    (0x046d, 0x082d, DELAY_INIT),
    (0x046d, 0x0841, DELAY_INIT),
    (0x046d, 0x0843, DELAY_INIT),
    (0x046d, 0x085b, DELAY_INIT),
    (0x046d, 0x085c, DELAY_INIT),
    // Logitech ConferenceCam CC3000e
    (0x046d, 0x0847, DELAY_INIT),
    (0x046d, 0x0848, DELAY_INIT),
    // Logitech PTZ Pro Camera
    (0x046d, 0x0853, DELAY_INIT),
    // Logitech Screen Share
    (0x046d, 0x086c, NO_LPM),
    // Logitech Quickcam Fusion
    (0x046d, 0x08c1, RESET_RESUME),
    // Logitech Quickcam Orbit MP
    (0x046d, 0x08c2, RESET_RESUME),
    // Logitech Quickcam Pro for Notebook
    (0x046d, 0x08c3, RESET_RESUME),
    // Logitech Quickcam Pro 5000
    (0x046d, 0x08c5, RESET_RESUME),
    // Logitech Quickcam OEM Dell Notebook
    (0x046d, 0x08c6, RESET_RESUME),
    // Logitech Quickcam OEM Cisco VT Camera II
    (0x046d, 0x08c7, RESET_RESUME),
    // Logitech Harmony 700-series
    (0x046d, 0xc122, DELAY_INIT),
    // Philips PSC805 audio device
    (0x0471, 0x0155, RESET_RESUME),
    // Plantronic Audio 655 DSP
    (0x047f, 0xc008, RESET_RESUME),
    // Plantronic Audio 648 USB
    (0x047f, 0xc013, RESET_RESUME),
    // Artisman Watchdog Dongle
    (0x04b4, 0x0526, CONFIG_INTF_STRINGS),
    // Microchip Joss Optical infrared touchboard device
    (0x04d8, 0x000c, CONFIG_INTF_STRINGS),
    // CarrolTouch 4000U
    (0x04e7, 0x0009, RESET_RESUME),
    // CarrolTouch 4500U
    (0x04e7, 0x0030, RESET_RESUME),
    // Samsung T5 EVO Portable SSD
    (0x04e8, 0x6200, NO_LPM),
    // Samsung Android phone modem - ID conflict with SPH-I500
    (0x04e8, 0x6601, CONFIG_INTF_STRINGS),
    // Elan Touchscreen
    (0x04f3, 0x0089, DEVICE_QUALIFIER),
    (0x04f3, 0x009b, DEVICE_QUALIFIER),
    (0x04f3, 0x010c, DEVICE_QUALIFIER),
    (0x04f3, 0x0125, DEVICE_QUALIFIER),
    (0x04f3, 0x016f, DEVICE_QUALIFIER),
    (0x04f3, 0x0381, NO_LPM),
    (0x04f3, 0x21b8, DEVICE_QUALIFIER),
    // Roland SC-8820
    (0x0582, 0x0007, RESET_RESUME),
    // Edirol SD-20
    (0x0582, 0x0027, RESET_RESUME),
    // Alcor Micro Corp. Hub
    (0x058f, 0x9254, RESET_RESUME),
    // appletouch
    (0x05ac, 0x021a, RESET_RESUME),
    // Genesys Logic hub, internally used by KY-688 USB 3.1 Type-C Hub
    (0x05e3, 0x0612, NO_LPM),
    // ELSA MicroLink 56K
    (0x05cc, 0x2267, RESET_RESUME),
    // Genesys Logic hub, internally used by Moshi USB to Ethernet Adapter
    (0x05e3, 0x0616, NO_LPM),
    // Avision AV600U
    (0x0638, 0x0a13, STRING_FETCH_255),
    // Prolific Single-LUN Mass Storage Card Reader
    (0x067b, 0x2731, DELAY_INIT | NO_LPM),
    // Saitek Cyborg Gold Joystick
    (0x06a3, 0x0006, CONFIG_INTF_STRINGS),
    // Agfa SNAPSCAN 1212U
    (0x06bd, 0x0001, RESET_RESUME),
    // Guillemot Webcam Hercules Dualpix Exchange (2nd ID)
    (0x06f8, 0x0804, RESET_RESUME),
    // Guillemot Webcam Hercules Dualpix Exchange
    (0x06f8, 0x3005, RESET_RESUME),
    // Guillemot Hercules DJ Console audio card (BZ 208357)
    (0x06f8, 0xb000, ENDPOINT_IGNORE),
    // Midiman M-Audio Keystation 88es
    (0x0763, 0x0192, RESET_RESUME),
    // SanDisk Ultra Fit and Ultra Flair
    (0x0781, 0x5583, NO_LPM),
    (0x0781, 0x5591, NO_LPM),
    // SanDisk Corp. SanDisk 3.2Gen1
    (0x0781, 0x5596, DELAY_INIT),
    (0x0781, 0x55a3, DELAY_INIT),
    // SanDisk Extreme 55AE
    (0x0781, 0x55ae, NO_LPM),
    // Avermedia Live Gamer Ultra 2.1 (GC553G2) - BOS descriptor fetch hangs at SuperSpeed Plus
    (0x07ca, 0x2553, NO_BOS),
    // Realforce 87U Keyboard
    (0x0853, 0x011b, NO_LPM),
    // M-Systems Flash Disk Pioneers
    (0x08ec, 0x1000, RESET_RESUME),
    // Baum Vario Ultra
    (0x0904, 0x6101, LINEAR_FRAME_INTR_BINTERVAL),
    (0x0904, 0x6102, LINEAR_FRAME_INTR_BINTERVAL),
    (0x0904, 0x6103, LINEAR_FRAME_INTR_BINTERVAL),
    // Silicon Motion Flash Drive
    (0x090c, 0x1000, DELAY_INIT),
    (0x090c, 0x2000, DELAY_INIT),
    // Sound Devices USBPre2
    (0x0926, 0x0202, ENDPOINT_IGNORE),
    // Sound Devices MixPre-D
    (0x0926, 0x0208, ENDPOINT_IGNORE),
    // Keytouch QWERTY Panel keyboard
    (0x0926, 0x3333, CONFIG_INTF_STRINGS),
    // Kingston DataTraveler 3.0
    (0x0951, 0x1666, NO_LPM | DELAY_INIT),
    // TOSHIBA TransMemory-Mx
    (0x0930, 0x1408, NO_LPM),
    // NVIDIA Jetson devices in Force Recovery mode
    (0x0955, 0x7018, RESET_RESUME),
    (0x0955, 0x7019, RESET_RESUME),
    (0x0955, 0x7418, RESET_RESUME),
    (0x0955, 0x7721, RESET_RESUME),
    (0x0955, 0x7c18, RESET_RESUME),
    (0x0955, 0x7e19, RESET_RESUME),
    (0x0955, 0x7f21, RESET_RESUME),
    // X-Rite/Gretag-Macbeth Eye-One Pro display colorimeter
    (0x0971, 0x2000, NO_SET_INTF),
    // ELMO L-12F document camera
    (0x09a1, 0x0028, DELAY_CTRL_MSG),
    // Broadcom BCM92035DGROM BT dongle
    (0x0a5c, 0x2021, RESET_RESUME),
    // MAYA44USB sound device
    (0x0a92, 0x0091, RESET_RESUME),
    // ASUS Base Station(T100)
    (0x0b05, 0x17e0, IGNORE_REMOTE_WAKEUP),
    // ASUS TUF 4K PRO - BOS descriptor fetch hangs at SuperSpeed Plus
    (0x0b05, 0x1ab9, NO_BOS),
    // Realtek Semiconductor Corp. Mass Storage Device (Multicard Reader)
    (0x0bda, 0x0151, CONFIG_INTF_STRINGS),
    // Realtek hub in Dell WD19 (Type-C)
    (0x0bda, 0x0487, NO_LPM),
    // Generic RTL8153 based ethernet adapters
    (0x0bda, 0x8153, NO_LPM),
    // SONiX USB DEVICE Touchpad
    (0x0c45, 0x7056, IGNORE_REMOTE_WAKEUP),
    // Elgato 4K X - BOS descriptor fetch hangs at SuperSpeed Plus
    (0x0fd9, 0x009b, NO_BOS),
    // Sony Xperia XZ1 Compact (lilac) smartphone in fastboot mode
    (0x0fce, 0x0dde, NO_LPM),
    // Action Semiconductor flash disk
    (0x10d6, 0x2200, STRING_FETCH_255),
    // novation SoundControl XL
    (0x1235, 0x0061, RESET_RESUME),
    // Focusrite Scarlett Solo USB
    (0x1235, 0x8211, DISCONNECT_SUSPEND),
    // Huawei 4G LTE module
    (0x12d1, 0x15bb, DISCONNECT_SUSPEND),
    (0x12d1, 0x15c1, DISCONNECT_SUSPEND),
    (0x12d1, 0x15c3, DISCONNECT_SUSPEND),
    // SKYMEDI USB_DRIVE
    (0x1516, 0x8628, RESET_RESUME),
    // Razer - Razer Blade Keyboard
    (0x1532, 0x0116, LINEAR_UFRAME_INTR_BINTERVAL),
    // Razer - Razer Kiyo Pro Webcam
    (0x1532, 0x0e05, NO_LPM),
    // Lenovo ThinkPad OneLink+ Dock twin hub controllers (VIA Labs VL812)
    (0x17ef, 0x1018, RESET_RESUME),
    (0x17ef, 0x1019, RESET_RESUME),
    // Lenovo USB-C to Ethernet Adapter RTL8153-04
    (0x17ef, 0x720c, NO_LPM),
    // Lenovo Powered USB-C Travel Hub (4X90S92381, RTL8153 GigE)
    (0x17ef, 0x721e, NO_LPM),
    // Lenovo ThinkCenter A630Z TI024Gen3 usb-audio
    (0x17ef, 0xa012, DISCONNECT_SUSPEND),
    // Lenovo ThinkPad USB-C Dock Gen2 Ethernet (RTL8153 GigE)
    (0x17ef, 0xa387, NO_LPM),
    // Lenovo ThinkPad USB-C Dock Gen2 USB 3.1 and USB 2.0 hub controllers
    (0x17ef, 0xa391, NO_LPM),
    (0x17ef, 0xa392, NO_LPM),
    // BUILDWIN Photo Frame
    (0x1908, 0x1315, HONOR_BNUMINTERFACES),
    // Protocol and OTG Electrical Test Device
    (0x1a0a, 0x0200, LINEAR_UFRAME_INTR_BINTERVAL),
    // Terminus Technology Inc. Hub
    (0x1a40, 0x0101, HUB_SLOW_RESET),
    // Corsair K70 RGB
    (0x1b1c, 0x1b13, DELAY_INIT | DELAY_CTRL_MSG),
    // Corsair Strafe
    (0x1b1c, 0x1b15, DELAY_INIT | DELAY_CTRL_MSG),
    // Corsair Strafe RGB
    (0x1b1c, 0x1b20, DELAY_INIT | DELAY_CTRL_MSG),
    // Corsair K70 LUX RGB
    (0x1b1c, 0x1b33, DELAY_INIT),
    // Corsair K70 LUX
    (0x1b1c, 0x1b36, DELAY_INIT),
    // Corsair K70 RGB RAPDIFIRE
    (0x1b1c, 0x1b38, DELAY_INIT | DELAY_CTRL_MSG),
    // START BP-850k Printer
    (0x1bc3, 0x0003, NO_SET_INTF),
    // MIDI keyboard WORLDE MINI
    (0x1c75, 0x0204, CONFIG_INTF_STRINGS),
    // Acer C120 LED Projector
    (0x1de1, 0xc102, NO_LPM),
    // Blackmagic Design Intensity Shuttle
    (0x1edb, 0xbd3b, NO_LPM),
    // Blackmagic Design UltraStudio SDI
    (0x1edb, 0xbd4f, NO_LPM),
    // Teclast disk
    (0x1f75, 0x0917, NO_LPM),
    // Hauppauge HVR-950q
    (0x2040, 0x7200, CONFIG_INTF_STRINGS),
    // VLI disk
    (0x2109, 0x0711, NO_LPM),
    // VIA Labs, Inc. USB2.0 Hub
    (0x2109, 0x2817, NO_LPM),
    // Raydium Touchscreen
    (0x2386, 0x3114, NO_LPM),
    (0x2386, 0x3119, NO_LPM),
    (0x2386, 0x350e, NO_LPM),
    // ShanWan Wireless Gamepad
    (0x2563, 0x0575, WINDOWS_CONFIG_REQ_SIZE),
    // UGREEN 35871 - BOS descriptor fetch hangs at SuperSpeed Plus
    (0x2b89, 0x5871, NO_BOS),
    // APTIV AUTOMOTIVE HUB
    (0x2c48, 0x0132, SHORT_SET_ADDRESS_REQ_TIMEOUT),
    // DJI CineSSD
    (0x2ca3, 0x0031, NO_LPM),
    // Alcor Link AK9563 SC Reader used in 2022 Lenovo ThinkPads
    (0x2ce3, 0x9563, NO_LPM),
    // ezcap401 - BOS descriptor fetch hangs at SuperSpeed Plus
    (0x32ed, 0x0401, NO_BOS),
    // GameSir G7 SE
    (0x3537, 0x10a0, WINDOWS_CONFIG_REQ_SIZE),
    // DELL USB GEN2
    (0x413c, 0xb062, NO_LPM | RESET_RESUME),
    // VCOM device
    (0x4296, 0x7570, CONFIG_INTF_STRINGS),
    // Noji-MCS SmartCard Reader
    (0x5131, 0x2007, FORCE_ONE_CONFIG),
    // INTEL VALUE SSD
    (0x8086, 0xf1a5, RESET_RESUME),
];

/// `usb_interface_quirk_list`: `USB_VENDOR_AND_INTERFACE_INFO` rows as
/// (idVendor, bInterfaceClass, bInterfaceSubClass, bInterfaceProtocol,
/// flags), matched against every configuration's interfaces once they
/// are read.
#[rustfmt::skip]
pub(crate) static USB_INTERFACE_QUIRK_LIST: &[(u16, u8, u8, u8, u32)] = &[
    // Logitech UVC Cameras
    (0x046d, 0x0e, 1, 0, RESET_RESUME),
];

/// `usb_endpoint_ignore`: the endpoints that a device with
/// `USB_QUIRK_ENDPOINT_IGNORE` does not really have, as (idVendor, idProduct,
/// bInterfaceNumber, bEndpointAddress).
#[rustfmt::skip]
pub(crate) static USB_ENDPOINT_IGNORE: &[(u16, u16, u8, u8)] = &[
    (0x06f8, 0xb000, 5, 0x01),
    (0x06f8, 0xb000, 5, 0x81),
    (0x0926, 0x0202, 1, 0x85),
    (0x0926, 0x0208, 1, 0x85),
];

/// `usb_amd_resume_quirk_list`: added for devices on an AMD Yangtze or
/// Taishan chipset's root ports (`usb_amd_resume_quirk`).
#[rustfmt::skip]
pub(crate) static USB_AMD_RESUME_QUIRK_LIST: &[(u16, u16, u32)] = &[
    // Lenovo Mouse with Pixart controller
    (0x17ef, 0x602e, RESET_RESUME),
    // Pixart Mouse
    (0x093a, 0x2500, RESET_RESUME),
    (0x093a, 0x2510, RESET_RESUME),
    (0x093a, 0x2521, RESET_RESUME),
    (0x03f0, 0x2b4a, RESET_RESUME),
    // Logitech Optical Mouse M90/M100
    (0x046d, 0xc05a, RESET_RESUME),
];
