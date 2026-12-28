// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/i40e/. See LICENSES.md.

//! The compiled module path against a host i40e PF model: CSRs, admin
//! queue firmware, LAN HMC and the queue pair's DMA. Register offsets and
//! values are Linux `i40e_register.h` / `i40e_adminq_cmd.h` /
//! `i40e_type.h` defines written out here, not this driver's constants;
//! the queue contexts are decoded from the HMC page the driver published.

use crate::module_hw::hmc;
use crate::module_test_support::{self as hw, Model};
use core::sync::atomic::Ordering;
use std::{sync::Mutex, vec::Vec};

const TOKEN: u64 = 9;
/// BAR0's handle in the shared model (`narf_bar_map_control` + 1).
const BAR: u64 = 1;
const MAC: [u8; 6] = [0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc];
const PF_ID: u32 = 1;
const BASE_QUEUE: u32 = 64;
const QS_HANDLE: u16 = 0x0123;
const VSI_SEID: u16 = 390;

// i40e_register.h
const PFGEN_CTRL: u64 = 0x0009_2400;
const GLGEN_RSTCTL: u64 = 0x000B_8180;
const GLGEN_RSTAT: u64 = 0x000B_8188;
const GLNVM_ULD: u64 = 0x000B_6008;
const GLNVM_SRCTL: u64 = 0x000B_6110;
const PFPM_APM: u64 = 0x000B_8080;
const PFPM_WUFC: u64 = 0x0006_B400;
const PF_FUNC_RID: u64 = 0x0009_C000;
const PFLAN_QALLOC: u64 = 0x001C_0400;
const PF_ATQBAL: u64 = 0x0008_0000;
const PF_ATQBAH: u64 = 0x0008_0100;
const PF_ATQH: u64 = 0x0008_0300;
const PF_ATQT: u64 = 0x0008_0400;
const PF_ARQBAL: u64 = 0x0008_0080;
const PF_ARQBAH: u64 = 0x0008_0180;
const PF_ARQH: u64 = 0x0008_0380;
const GLHMC_LANTXOBJSZ: u64 = 0x000C_2004;
const GLHMC_LANQMAX: u64 = 0x000C_2008;
const GLHMC_LANRXOBJSZ: u64 = 0x000C_200C;
const PFHMC_SDCMD: u64 = 0x000C_0000;
const PFHMC_SDDATALOW: u64 = 0x000C_0100;
const PFHMC_SDDATAHIGH: u64 = 0x000C_0200;
const GLHMC_LANTXBASE: u64 = 0x000C_6200 + PF_ID as u64 * 4;
const GLHMC_LANTXCNT: u64 = 0x000C_6300 + PF_ID as u64 * 4;
const GLHMC_LANRXBASE: u64 = 0x000C_6400 + PF_ID as u64 * 4;
const GLHMC_LANRXCNT: u64 = 0x000C_6500 + PF_ID as u64 * 4;
const QTX_ENA0: u64 = 0x0010_0000;
const QTX_CTL0: u64 = 0x0010_4000;
const QTX_TAIL0: u64 = 0x0010_8000;
const QTX_HEAD0: u64 = 0x000E_4000;
const QRX_ENA0: u64 = 0x0012_0000;
const QRX_TAIL0: u64 = 0x0012_8000;
const GLLAN_TXPRE_QDIS0: u64 = 0x000E_6500;
const PFINT_ICR0: u64 = 0x0003_8780;
const PFINT_ICR0_ENA: u64 = 0x0003_8800;
const PFINT_DYN_CTL0: u64 = 0x0003_8480;
const PFINT_LNKLST0: u64 = 0x0003_8500;
const PFINT_ITR0_RX: u64 = 0x0003_8000;
const PFINT_ITR0_TX: u64 = 0x0003_8080;
const QINT_RQCTL0: u64 = 0x0003_A000;
const QINT_TQCTL0: u64 = 0x0003_C000;
const PFQF_HENA0: u64 = 0x0024_5900;
const PFQF_HENA1: u64 = 0x0024_5980;

// PFINT_ICR0 causes.
const ICR0_ECC_ERR: u32 = 1 << 16;
const ICR0_ADMINQ: u32 = 1 << 30;
// QENA_REQ / QENA_STAT.
const QENA_REQ: u32 = 1;
const QENA_STAT: u32 = 1 << 2;
// Admin queue descriptor flags.
const AQ_DD: u16 = 1;
const AQ_CMP: u16 = 2;
const AQ_RD: u16 = 1 << 10;
const AQ_BUF: u16 = 1 << 12;
// i40e_type.h TX descriptor: EOP | RS | ICRC in the command field.
const TXD_CMD_EOP_RS_ICRC: u64 = 0x7;
// i40e_type.h RX write-back: DD, EOF, RXE (error bit 0 at bit 19).
const RXD_DD: u64 = 1;
const RXD_EOF: u64 = 1 << 1;
const RXD_RXE: u64 = 1 << 19;

/// The PF's firmware and queue engines.
#[derive(Default)]
struct Fw {
    atq_head: u32,
    arq_head: u32,
    pf_resets: usize,
    opcodes: Vec<u16>,
    driver_name: Vec<u8>,
    filters: Vec<[u8; 6]>,
    /// `mac_address_write`: the flags, and the address in its two parts.
    mac_writes: Vec<(u16, u16, u32)>,
    vsi: Vec<u8>,
    link_up: bool,
    auto_tx: bool,
    tx_head: usize,
    rx_next: usize,
    rx_tail: usize,
    sent: Vec<Vec<u8>>,
    /// Last `GLLAN_TXPRE_QDIS` command (its SET/CLEAR bits self-clear).
    txpre: u32,
    /// `GLGEN_RSTAT` reads busy until the clock reaches this.
    global_reset_until: u64,
}

static FW: Mutex<Option<Fw>> = Mutex::new(None);

fn fw<R>(f: impl FnOnce(&mut Fw) -> R) -> R {
    f(FW.lock().unwrap().get_or_insert_with(Fw::default))
}

fn rd(m: &Model, off: u64) -> u32 {
    m.reg(BAR, off)
}

fn bus64(m: &Model, lo: u64, hi: u64) -> u64 {
    u64::from(rd(m, lo)) | (u64::from(rd(m, hi)) << 32)
}

/// The FPM page published as segment descriptor 0.
fn hmc_page(m: &Model) -> *mut u8 {
    assert_eq!(rd(m, PFHMC_SDCMD), 1 << 31, "SD 0 written");
    let low = rd(m, PFHMC_SDDATALOW);
    assert_eq!(low & 0x803, 0x803, "valid direct SD, 512 backing pages");
    let bus = u64::from(low & !0xFFF) | (u64::from(rd(m, PFHMC_SDDATAHIGH)) << 32);
    m.ptr(bus)
}

fn ctx(m: &Model, base_reg: u64, len: usize) -> Vec<u8> {
    let offset = u64::from(rd(m, base_reg)) * 512;
    // SAFETY: the context lies inside the driver's live 4 KiB FPM page.
    unsafe { core::slice::from_raw_parts(hmc_page(m).add(offset as usize), len) }.to_vec()
}

fn field(ctx: &[u8], table: &'static [hmc::CtxField], name: &str) -> u64 {
    hmc::read_ctx_field(ctx, hmc::ctx_field(table, name).unwrap())
}

fn tx_ctx(m: &Model) -> Vec<u8> {
    ctx(m, GLHMC_LANTXBASE, 128)
}

fn rx_ctx(m: &Model) -> Vec<u8> {
    ctx(m, GLHMC_LANRXBASE, 32)
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

/// Execute one ATQ command the way firmware would.
fn firmware(m: &Model, fw: &mut Fw, desc: &mut [u8; 32]) {
    let opcode = le16(&desc[2..4]);
    let flags = le16(&desc[0..2]);
    let buf_len = usize::from(le16(&desc[4..6]));
    let buf = if flags & AQ_BUF != 0 {
        let bus = (u64::from(u32::from_le_bytes(desc[24..28].try_into().unwrap())) << 32)
            | u64::from(u32::from_le_bytes(desc[28..32].try_into().unwrap()));
        m.ptr(bus)
    } else {
        core::ptr::null_mut()
    };
    // SAFETY: the driver's live AQ data buffer holds `buf_len` bytes.
    let data = |len: usize| unsafe { core::slice::from_raw_parts_mut(buf, len) };
    fw.opcodes.push(opcode);
    let mut out_len = buf_len;
    match opcode {
        // get_version: i40e_aqc_get_version's le16 fw_major/minor and
        // api_major/minor after rom_ver and fw_build.
        0x0001 => {
            desc[16 + 8..16 + 10].copy_from_slice(&9u16.to_le_bytes());
            desc[16 + 10..16 + 12].copy_from_slice(&20u16.to_le_bytes());
            desc[16 + 12..16 + 14].copy_from_slice(&1u16.to_le_bytes());
            desc[16 + 14..16 + 16].copy_from_slice(&15u16.to_le_bytes());
        }
        0x0002 => {
            assert_ne!(flags & AQ_RD, 0);
            fw.driver_name = data(buf_len).to_vec();
        }
        // mac_address_read: I40E_AQC_LAN_ADDR_VALID, pf_lan_mac first.
        0x0107 => {
            desc[16..18].copy_from_slice(&0x10u16.to_le_bytes());
            data(24)[..6].copy_from_slice(&MAC);
            out_len = 24;
        }
        // get_switch_config: MAC, PF and the one main VSI.
        0x0200 => {
            let out = data(64);
            out.fill(0);
            out[0..2].copy_from_slice(&3u16.to_le_bytes());
            out[2..4].copy_from_slice(&3u16.to_le_bytes());
            for (i, (kind, seid)) in [(1u8, 2u16), (2, 16), (19, VSI_SEID)].iter().enumerate() {
                let e = &mut out[16 + i * 16..32 + i * 16];
                e[0] = *kind;
                e[2..4].copy_from_slice(&seid.to_le_bytes());
            }
            out_len = 64;
        }
        // update_vsi_parameters: copy the sections flagged valid.
        0x0211 => {
            assert_ne!(flags & AQ_RD, 0);
            assert_eq!(le16(&desc[16..18]), VSI_SEID);
            let props = data(128).to_vec();
            let valid = le16(&props[0..2]);
            if valid & 0x0004 != 0 {
                fw.vsi[8..14].copy_from_slice(&props[8..14]);
            }
            if valid & 0x0040 != 0 {
                fw.vsi[28..78].copy_from_slice(&props[28..78]);
            }
        }
        // get_vsi_parameters: echo seid and vsi number.
        0x0212 => {
            assert_eq!(le16(&desc[16..18]), VSI_SEID);
            desc[18..20].copy_from_slice(&7u16.to_le_bytes());
            data(128).copy_from_slice(&fw.vsi);
            out_len = 128;
        }
        // add_macvlan: one element, result byte 12 = filter accepted.
        0x0250 => {
            assert_eq!(le16(&desc[16..18]), 1);
            assert_eq!(le16(&desc[18..20]), VSI_SEID | 0x8000);
            let element = data(16);
            fw.filters.push(element[..6].try_into().unwrap());
            element[12] = 0;
        }
        // get_link_status: 10 Gb/s, LINK_UP.
        0x0607 => {
            desc[16 + 3] = 0x08;
            desc[16 + 4] = u8::from(fw.link_up);
        }
        0x0108 => fw.mac_writes.push((
            le16(&desc[16..18]),
            le16(&desc[18..20]),
            u32::from_le_bytes(desc[20..24].try_into().unwrap()),
        )),
        // nvm_read: no word disables Wake-on-LAN, and it is no OCP card.
        0x0701 => data(2).fill(0),
        // debug_read_register: no port of PRTGEN_CNF is disabled.
        0xff03 => desc[28..32].fill(0),
        0x0003 | 0x0008 | 0x0009 | 0x0110 | 0x0605 => {}
        other => panic!("unexpected admin command {other:#x}"),
    }
    desc[0..2].copy_from_slice(&(flags | AQ_DD | AQ_CMP).to_le_bytes());
    desc[4..6].copy_from_slice(&(out_len as u16).to_le_bytes());
    desc[6..8].copy_from_slice(&0u16.to_le_bytes());
}

fn run_atq(m: &mut Model, fw: &mut Fw, tail: u32) {
    // The driver rewinds ATQT before the ring base is programmed.
    if fw.atq_head != tail {
        let ring = m.ptr(bus64(m, PF_ATQBAL, PF_ATQBAH));
        run_atq_ring(m, fw, ring, tail);
    }
    m.regs.insert((BAR, PF_ATQH), fw.atq_head);
}

fn run_atq_ring(m: &Model, fw: &mut Fw, ring: *mut u8, tail: u32) {
    while fw.atq_head != tail {
        // SAFETY: the ATQ is a live 32-entry, 32-byte descriptor ring.
        let slot = unsafe { ring.add(fw.atq_head as usize * 32) };
        let mut desc = [0u8; 32];
        // SAFETY: as above.
        unsafe { core::ptr::copy_nonoverlapping(slot, desc.as_mut_ptr(), 32) };
        firmware(m, fw, &mut desc);
        // SAFETY: as above.
        unsafe { core::ptr::copy_nonoverlapping(desc.as_ptr(), slot, 32) };
        fw.atq_head = (fw.atq_head + 1) % 32;
    }
}

/// Post one firmware event on the ARQ (`i40e_clean_arq_element`'s view).
fn post_event(opcode: u16) {
    let mut m = hw::MODEL.lock().unwrap();
    let head = fw(|fw| {
        let ring = m.ptr(bus64(&m, PF_ARQBAL, PF_ARQBAH));
        // SAFETY: live ARQ ring; the slot was armed by the driver.
        unsafe {
            let d = ring.add(fw.arq_head as usize * 32);
            assert_ne!(le16(core::slice::from_raw_parts(d, 2)) & AQ_BUF, 0, "armed");
            d.add(2).cast::<u16>().write_unaligned(opcode.to_le());
            d.cast::<u16>().write_unaligned((AQ_DD | AQ_CMP).to_le());
        }
        fw.arq_head = (fw.arq_head + 1) % 32;
        fw.arq_head
    });
    m.regs.insert((BAR, PF_ARQH), head);
    m.regs.insert((BAR, PFINT_ICR0), ICR0_ADMINQ);
}

/// Send what the TX queue holds, up to its tail, and write back the head.
fn run_tx(m: &mut Model, fw: &mut Fw, tail: usize) {
    let ctx = tx_ctx(m);
    let table = hmc::TXQ_CTX_FIELDS;
    let ring = m.ptr(field(&ctx, table, "base") * 128);
    let qlen = field(&ctx, table, "qlen") as usize;
    assert_eq!(field(&ctx, table, "head_wb_ena"), 1);
    let wb = m.ptr(field(&ctx, table, "head_wb_addr"));
    while fw.tx_head != tail {
        // SAFETY: the driver's live TX ring, 16-byte data descriptors.
        unsafe {
            let d = ring.add(fw.tx_head * 16).cast::<u64>();
            let addr = u64::from_le(d.read());
            let qw1 = u64::from_le(d.add(1).read());
            assert_eq!(qw1 & 0xF, 0, "DTYPE data");
            assert_eq!((qw1 >> 4) & 0x3FF, TXD_CMD_EOP_RS_ICRC);
            let len = ((qw1 >> 34) & 0x3FFF) as usize;
            fw.sent
                .push(core::slice::from_raw_parts(m.ptr(addr), len).to_vec());
        }
        fw.tx_head = (fw.tx_head + 1) % qlen;
    }
    // SAFETY: the head write-back word follows the ring.
    unsafe {
        wb.cast::<u32>()
            .write_unaligned((fw.tx_head as u32).to_le())
    };
}

fn qena(m: &mut Model, off: u64, value: u32) {
    let stat = if value & QENA_REQ != 0 { QENA_STAT } else { 0 };
    m.regs.insert((BAR, off), (value & !QENA_STAT) | stat);
}

fn on_write(m: &mut Model, bar: u64, off: u64, value: u32) {
    if bar != BAR {
        return;
    }
    let mut guard = FW.lock().unwrap();
    let fw = guard.get_or_insert_with(Fw::default);
    match off {
        PFGEN_CTRL if value & 1 != 0 => {
            // PFSWR completes at once and resets the PF's queue state.
            fw.pf_resets += 1;
            m.regs.insert((BAR, off), value & !1);
            for reg in [QTX_ENA0, QRX_ENA0, PFINT_ICR0, PFINT_ICR0_ENA] {
                m.regs.insert((BAR, reg), 0);
            }
            fw.tx_head = 0;
            fw.rx_next = 0;
        }
        // A word of shadow RAM: DONE, and 0 in GLNVM_SRDATA.
        GLNVM_SRCTL => {
            m.regs.insert((BAR, off), value | (1 << 31));
        }
        PF_ATQH => fw.atq_head = value,
        PF_ATQT => run_atq(m, fw, value),
        PF_ARQH => fw.arq_head = value,
        QTX_ENA0 | QRX_ENA0 => qena(m, off, value),
        QTX_HEAD0 => fw.tx_head = value as usize,
        QTX_TAIL0 if fw.auto_tx => run_tx(m, fw, value as usize),
        QRX_TAIL0 => fw.rx_tail = value as usize,
        GLLAN_TXPRE_QDIS0 => {
            fw.txpre = value;
            m.regs.insert((BAR, off), value & 0x7FF);
        }
        _ => {}
    }
}

fn on_read(m: &mut Model, bar: u64, off: u64) -> Option<u32> {
    if bar != BAR {
        return None;
    }
    match off {
        // Read-to-clear.
        PFINT_ICR0 => m.regs.insert((BAR, off), 0),
        GLGEN_RSTAT => {
            let until = fw(|fw| fw.global_reset_until);
            let now = hw::CLOCK.load(Ordering::Relaxed);
            if now < until {
                // 1 ms of device time per poll.
                hw::CLOCK.fetch_add(1_000_000, Ordering::Relaxed);
                Some(1)
            } else {
                Some(0)
            }
        }
        _ => None,
    }
}

fn setup() {
    let mut vsi = std::vec![0u8; 128];
    // Contiguous map, 64 queues in TC0, queue-set handle.
    vsi[62..64].copy_from_slice(&(6u16 << 9).to_le_bytes());
    vsi[96..98].copy_from_slice(&QS_HANDLE.to_le_bytes());
    *FW.lock().unwrap() = Some(Fw {
        vsi,
        link_up: true,
        auto_tx: true,
        ..Fw::default()
    });
    let mut m = hw::MODEL.lock().unwrap();
    m.vendor = 0x8086;
    m.device = 0x1572;
    m.bar_len = 4 << 20;
    m.write_hook = Some(on_write);
    m.read_hook = Some(on_read);
    power_on(&mut m);
}

/// The registers of a PF that just got its power: what the NVM loads.
fn power_on(m: &mut Model) {
    m.regs.retain(|&(bar, _), _| bar != BAR);
    for (reg, value) in [
        (GLNVM_ULD, 0x18),
        (GLNVM_SRCTL, 1 << 31),
        (GLGEN_RSTCTL, 1),
        (PF_FUNC_RID, PF_ID),
        (
            PFLAN_QALLOC,
            (1 << 31) | ((BASE_QUEUE + 63) << 16) | BASE_QUEUE,
        ),
        (GLHMC_LANTXOBJSZ, 7),
        (GLHMC_LANRXOBJSZ, 5),
        (GLHMC_LANQMAX, 1536),
    ] {
        m.regs.insert((BAR, reg), value);
    }
}

fn reg(off: u64) -> u32 {
    hw::MODEL.lock().unwrap().reg(BAR, off)
}

fn frame(tag: u8, len: usize) -> Vec<u8> {
    let mut frame = std::vec![tag; len];
    frame[..6].copy_from_slice(&MAC);
    frame
}

/// Complete the next RX descriptor the driver handed the device.
fn inject(packet: &[u8], status: u64) {
    let m = hw::MODEL.lock().unwrap();
    let ctx = rx_ctx(&m);
    let ring = m.ptr(field(&ctx, hmc::RXQ_CTX_FIELDS, "base") * 128);
    fw(|fw| {
        assert_ne!(fw.rx_next, fw.rx_tail, "RX slot not owned by the device");
        // SAFETY: the driver's live RX ring and the buffer it armed.
        unsafe {
            let d = ring.add(fw.rx_next * 16).cast::<u64>();
            let buffer = u64::from_le(d.read());
            core::ptr::copy_nonoverlapping(packet.as_ptr(), m.ptr(buffer), packet.len());
            // Write-back replaces the buffer address.
            d.write(0x5a5a_5a5a_5a5a_5a5a);
            d.add(1)
                .write((((packet.len() as u64) << 38) | status).to_le());
        }
        fw.rx_next = (fw.rx_next + 1) % 256;
    });
}

fn received() -> Vec<Vec<u8>> {
    core::mem::take(&mut hw::MODEL.lock().unwrap().rx)
}

fn sent() -> Vec<Vec<u8>> {
    fw(|fw| core::mem::take(&mut fw.sent))
}

#[test]
fn module_matches_linux_i40e() {
    probe_datapath_and_recovery();
    x722_firmware_wakes_on_magic_packets();
}

/// An X722 has its firmware look for the magic packet
/// (`i40e_enable_mc_magic_wake`), before the admin queue goes.
fn x722_firmware_wakes_on_magic_packets() {
    *hw::MODEL.lock().unwrap() = Model::default();
    setup();
    hw::MODEL.lock().unwrap().device = 0x37d0;
    assert_eq!(crate::module_probe::register(), 0);
    assert_eq!(hw::probe(TOKEN + 1), 0);
    assert_eq!(hw::wol(), (0x20, 0x20));
    fw(|fw| fw.opcodes.clear());
    assert_eq!(hw::suspend(), 0);
    fw(|fw| {
        assert_eq!(fw.opcodes, [0x0108u16, 0x0108, 0x0003]);
        // LAA_WOL, then MC_MAG_EN | WOL_PRESERVE_ON_PFR | UPDATE_MC_MAG.
        assert_eq!(
            fw.mac_writes,
            [
                (0x4000u16, 0x001bu16, 0x21aa_bbccu32),
                (0xc300, 0x001b, 0x21aa_bbcc)
            ]
        );
    });
    assert_eq!((reg(PFPM_APM), reg(PFPM_WUFC)), (1, 2));
    assert_eq!(hw::resume(), 0);
    crate::module_probe::exit();
}

fn probe_datapath_and_recovery() {
    setup();
    assert_eq!(crate::module_probe::register(), 0);

    // A global reset longer than GRSTDEL x 20 x 100 ms fails the probe
    // before the PF is touched.
    let now = hw::CLOCK.load(Ordering::Relaxed);
    fw(|fw| fw.global_reset_until = now + 2_500_000_000);
    assert_eq!(hw::probe(TOKEN), -110);
    assert_eq!(fw(|fw| fw.pf_resets), 0);
    assert!(!hw::MODEL.lock().unwrap().tx_queue);

    // One that ends inside the budget is waited out, and it already reset
    // the PF, so PFSWR is not pulsed (Linux i40e_pf_reset).
    let now = hw::CLOCK.load(Ordering::Relaxed);
    fw(|fw| fw.global_reset_until = now + 1_500_000_000);
    assert_eq!(hw::probe(TOKEN), 0);
    assert!(hw::CLOCK.load(Ordering::Relaxed) >= now + 1_500_000_000);
    fw(|fw| {
        assert_eq!(fw.pf_resets, 0);
        // get_version, driver_version, clear_pxe_mode, MAC read, switch,
        // VSI read, VLAN update, queue-map update, VSI re-read, filters,
        // link restart, link status; then the NVM word on Wake-on-LAN, with
        // the NVM owned, and the four ports.
        assert_eq!(
            fw.opcodes,
            [
                0x0001u16, 0x0002, 0x0110, 0x0107, 0x0200, 0x0212, 0x0211, 0x0211, 0x0212, 0x0250,
                0x0250, 0x0605, 0x0607, 0x0008, 0x0009, 0xff03, 0xff03, 0xff03, 0xff03
            ]
        );
        assert_eq!(fw.driver_name, b"narf-i40e");
        assert_eq!(fw.filters, [MAC, [0xFF; 6]]);
        // TC0 now maps one queue at offset 0; VLAN mode ALL | EMOD_NOTHING.
        assert_eq!(le16(&fw.vsi[62..64]), 0);
        assert_eq!(fw.vsi[12], 0x1B);
    });
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.retain, "DMA pinned until a proven quiesce");
        assert!(m.tx_queue && m.tx_running);
        assert_eq!(m.tx_ring_len, 256);
        assert!(m.irq && m.budgeted, "MSI-X vector drives the poller");
        assert_eq!(m.irq_mask, None, "the NIC masks itself via DYN_CTL0");
        assert!(m.carrier);

        let tx = tx_ctx(&m);
        let t = hmc::TXQ_CTX_FIELDS;
        let tx_ring = field(&tx, t, "base") * 128;
        let rx = rx_ctx(&m);
        let r = hmc::RXQ_CTX_FIELDS;
        let checks = [
            ("LANTXBASE at FPM 0", rd(&m, GLHMC_LANTXBASE) == 0),
            ("LANTXCNT", rd(&m, GLHMC_LANTXCNT) == 1),
            (
                "LANRXBASE after one aligned TX object",
                rd(&m, GLHMC_LANRXBASE) == 1,
            ),
            ("LANRXCNT", rd(&m, GLHMC_LANRXCNT) == 1),
            ("TX ctx new_context", field(&tx, t, "new_context") == 1),
            ("TX ctx qlen", field(&tx, t, "qlen") == 256),
            (
                "TX ctx head write-back after the ring",
                field(&tx, t, "head_wb_addr") == tx_ring + 4096,
            ),
            (
                "TX ctx rdylist = qs_handle[0]",
                field(&tx, t, "rdylist") == u64::from(QS_HANDLE),
            ),
            ("RX ctx qlen", field(&rx, r, "qlen") == 256),
            ("RX ctx dbuff 2 KiB", field(&rx, r, "dbuff") == 16),
            ("RX ctx rxmax", field(&rx, r, "rxmax") == 1522),
            ("RX ctx crcstrip", field(&rx, r, "crcstrip") == 1),
            ("RX ctx 16-byte descriptors", field(&rx, r, "dsize") == 0),
            // QTX_CTL: PFVF_Q = PF, PF_INDX.
            ("QTX_CTL", rd(&m, QTX_CTL0) == 0x2 | (PF_ID << 2)),
            ("QTX_ENA", rd(&m, QTX_ENA0) == QENA_REQ | QENA_STAT),
            ("QRX_ENA", rd(&m, QRX_ENA0) == QENA_REQ | QENA_STAT),
            // CLEAR_QDIS for absolute queue 64.
            ("TXPRE_QDIS", fw(|fw| fw.txpre) == (1 << 31) | BASE_QUEUE),
            ("QRX_TAIL = count - 1", rd(&m, QRX_TAIL0) == 255),
            ("RSS hash off", rd(&m, PFQF_HENA0) | rd(&m, PFQF_HENA1) == 0),
            ("ITR0 RX 20K", rd(&m, PFINT_ITR0_RX) == 25),
            ("ITR0 TX 20K", rd(&m, PFINT_ITR0_TX) == 25),
            ("LNKLST0 = RX queue 0", rd(&m, PFINT_LNKLST0) == 0),
            // CAUSE_ENA | ITR RX | next TX queue 0.
            ("QINT_RQCTL", rd(&m, QINT_RQCTL0) == 0x4800_0000),
            // CAUSE_ENA | ITR TX | end of list.
            ("QINT_TQCTL", rd(&m, QINT_TQCTL0) == 0x47FF_0800),
            // ADMINQ | ECC | MAL_DETECT | GRST | PCI_EXCEPTION | HMC_ERR.
            ("ICR0_ENA", rd(&m, PFINT_ICR0_ENA) == 0x4439_0000),
            (
                "vector masked until the poller rearms it",
                rd(&m, PFINT_DYN_CTL0) == 0x18,
            ),
        ];
        let failures: Vec<_> = checks.iter().filter(|(_, ok)| !ok).collect();
        assert!(failures.is_empty(), "{failures:?}");
    }

    // Link details from get_link_status; the vector is rearmed (INTENA |
    // CLEARPBA, no ITR update) once the poll finds nothing left to do.
    assert_eq!(hw::poll(TOKEN), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!((m.speed, m.duplex), (10_000u32, 2u32));
        assert_eq!(m.reg(BAR, PFINT_DYN_CTL0), 0x1B);
    }

    // Queued TX: transmit only posts; the poll reports FIFO completion.
    let out = frame(0x11, 60);
    assert_eq!(hw::transmit(TOKEN, &out), 0);
    assert_eq!(sent(), [out]);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 1);

    // I40E_MIN_TX_LEN: a 14-byte frame goes out zero-padded to 17; the
    // kernel is told the 14 bytes it handed over.
    let short = frame(0x12, 14);
    assert_eq!(hw::transmit(TOKEN, &short), 0);
    let mut padded = short.clone();
    padded.resize(17, 0);
    assert_eq!(sent(), [padded]);
    assert_eq!(hw::poll(TOKEN), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_completed, 2);
        assert!(m.tx_pending.is_empty());
    }

    // RX: a good frame is delivered and its slot returned at the tail.
    let good = frame(0x22, 64);
    inject(&good, RXD_DD | RXD_EOF);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(received(), [good]);
    assert_eq!(reg(QRX_TAIL0), 0);

    // RXE drops; a frame without EOF is dropped through its last part.
    inject(&frame(0x33, 64), RXD_DD | RXD_EOF | RXD_RXE);
    inject(&frame(0x44, 64), RXD_DD);
    inject(&frame(0x44, 64), RXD_DD | RXD_EOF);
    let after = frame(0x55, 64);
    inject(&after, RXD_DD | RXD_EOF);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(received(), [after]);
    assert_eq!(reg(QRX_TAIL0), 4);

    // The kernel's synchronous RX drain takes one frame at a time.
    let drained = frame(0x60, 64);
    inject(&drained, RXD_DD | RXD_EOF);
    assert_eq!(hw::drain(TOKEN), 1);
    assert_eq!(received(), [drained]);
    assert_eq!(hw::drain(TOKEN), 0);

    // The drain and the poller share one RX claim; the poller delivers
    // after releasing it, so a drain nested in that delivery progresses.
    let first = frame(0x66, 64);
    let second = frame(0x77, 64);
    inject(&first, RXD_DD | RXD_EOF);
    inject(&second, RXD_DD | RXD_EOF);
    hw::MODEL.lock().unwrap().nested_drain = true;
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(received(), [first, second]);
    assert!(!hw::MODEL.lock().unwrap().nested_drain);

    // A link-status event refreshes the link; firmware's LSE is rearmed.
    fw(|fw| fw.link_up = false);
    post_event(0x0607);
    let _ = hw::poll(TOKEN);
    assert!(!hw::MODEL.lock().unwrap().carrier);
    assert_eq!(hw::transmit(TOKEN, &frame(0x78, 60)), -100);
    fw(|fw| fw.link_up = true);
    post_event(0x0607);
    let _ = hw::poll(TOKEN);
    assert!(hw::MODEL.lock().unwrap().carrier);
    assert_eq!(hw::poll(TOKEN), 0);

    // A TX timeout resets the TX queue alone instead of failing.
    fw(|fw| fw.auto_tx = false);
    assert_eq!(hw::transmit(TOKEN, &frame(0x88, 60)), 0);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_resets, 0);
    hw::CLOCK.fetch_add(6_000_000_000, Ordering::Relaxed);
    let _ = hw::poll(TOKEN);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_resets, 1);
        assert!(m.tx_running, "TX resumed after the queue reset");
        assert!(m.tx_pending.is_empty());
        assert_eq!(m.reg(BAR, QTX_ENA0), QENA_REQ | QENA_STAT);
        assert!(m.carrier);
    }
    fw(|fw| {
        assert_eq!(fw.pf_resets, 0, "queue reset needs no PF reset");
        fw.auto_tx = true;
        fw.sent.clear();
    });
    let resumed = frame(0x99, 60);
    assert_eq!(hw::transmit(TOKEN, &resumed), 0);
    assert_eq!(sent(), [resumed]);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 3);

    // A fatal cause rebuilds the PF (i40e_do_reset + i40e_rebuild) and
    // traffic resumes on the same interface.
    fw(|fw| fw.opcodes.clear());
    hw::MODEL
        .lock()
        .unwrap()
        .regs
        .insert((BAR, PFINT_ICR0), ICR0_ECC_ERR);
    let _ = hw::poll(TOKEN);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_resets, 2);
        assert!(m.tx_running);
        assert!(m.carrier);
        assert_eq!(m.reg(BAR, QTX_ENA0), QENA_REQ | QENA_STAT);
        assert_eq!(m.reg(BAR, PFINT_ICR0_ENA), 0x4439_0000);
    }
    fw(|fw| {
        assert_eq!(fw.pf_resets, 1);
        assert_eq!(
            fw.opcodes.first(),
            Some(&0x0001u16),
            "admin queue reinitialised"
        );
    });
    let rebuilt = frame(0xaa, 60);
    assert_eq!(hw::transmit(TOKEN, &rebuilt), 0);
    assert_eq!(sent(), [rebuilt]);
    let back = frame(0xab, 64);
    inject(&back, RXD_DD | RXD_EOF);
    let _ = hw::poll(TOKEN);
    assert_eq!(received(), [back]);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 4);

    // A sleep tears the PF down and arms the magic packet, which i40e_probe
    // switched on (i40e_io_suspend); resume resets and rebuilds the PF.
    assert_eq!(hw::wol(), (0x20, 0x20));
    assert_eq!(hw::MODEL.lock().unwrap().wakeup, Some(true));
    assert_eq!(hw::set_wol(0x01), -95, "magic packet only");
    fw(|fw| fw.opcodes.clear());
    assert_eq!(hw::suspend(), 0);
    assert_eq!(hw::transmit(TOKEN, &frame(0xb0, 60)), -100);
    fw(|fw| {
        assert_eq!(fw.opcodes, [0x0003u16], "the firmware arms by itself");
        assert_eq!(fw.pf_resets, 1);
        fw.opcodes.clear();
    });
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!((rd(&m, PFPM_APM), rd(&m, PFPM_WUFC)), (1, 2));
        assert_eq!(rd(&m, QTX_ENA0) & QENA_REQ, 0);
        assert_eq!(rd(&m, QRX_ENA0) & QENA_REQ, 0);
        assert_eq!(rd(&m, PFINT_ICR0_ENA), 0);
        assert_eq!(rd(&m, PFHMC_SDDATALOW), 0, "SD 0 invalidated");
        assert_eq!(rd(&m, PF_ATQBAL), 0);
        assert!(!m.carrier);
        power_on(&mut m);
    }
    assert_eq!(hw::resume(), 0);
    fw(|fw| {
        assert_eq!(fw.pf_resets, 2);
        assert_eq!(fw.opcodes.first(), Some(&0x0001u16));
    });
    assert_eq!((reg(PFPM_APM), reg(PFPM_WUFC)), (0, 0));
    assert_eq!(reg(QTX_ENA0), QENA_REQ | QENA_STAT);
    assert_eq!(reg(PFINT_ICR0_ENA), 0x4439_0000);
    assert_eq!(reg(PFINT_DYN_CTL0), 0x1B);
    let _ = hw::poll(TOKEN);
    let woken = frame(0xba, 60);
    assert_eq!(hw::transmit(TOKEN, &woken), 0);
    assert_eq!(sent(), [woken.clone()]);
    inject(&woken, RXD_DD | RXD_EOF);
    let _ = hw::poll(TOKEN);
    assert_eq!(received(), [woken]);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 5);

    // With the magic packet off nothing is armed.
    assert_eq!(hw::set_wol(0), 0);
    assert_eq!(hw::MODEL.lock().unwrap().wakeup, Some(false));
    assert_eq!(hw::suspend(), 0);
    assert_eq!((reg(PFPM_APM), reg(PFPM_WUFC)), (0, 0));
    assert_eq!(hw::resume(), 0);

    // Unload: queues stopped, firmware told, SD invalidated, PF reset and
    // bus mastering off before the DMA mappings are released.
    fw(|fw| fw.opcodes.clear());
    crate::module_probe::exit();
    fw(|fw| {
        assert_eq!(fw.opcodes, [0x0003u16]);
        assert_eq!(fw.pf_resets, 4);
    });
    let m = hw::MODEL.lock().unwrap();
    assert!(!m.retain);
    assert_eq!(m.reg(BAR, QTX_ENA0) & QENA_REQ, 0);
    assert_eq!(m.reg(BAR, QRX_ENA0) & QENA_REQ, 0);
    assert_eq!(m.reg(BAR, PFHMC_SDDATALOW), 0, "SD 0 invalidated");
    assert_eq!(m.reg(BAR, PF_ATQBAL), 0);
}
