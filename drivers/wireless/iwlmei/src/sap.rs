// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The SAP wire format: Linux `drivers/net/wireless/intel/iwlwifi/mei/sap.h`
//! and `iwl-mei.h`, plus the shared-area layout `main.c` defines.
//!
//! Every structure is `__packed` little-endian in Linux; here each one is a
//! byte length and an encoder or parser over byte slices, so the layout is
//! explicit and checked by the smokes against the Linux struct sizes.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

// ── ME messages (over the MEI client) ──────────────────────────────

/// `enum iwl_sap_me_msg_id`.
pub const SAP_ME_MSG_START: u32 = 1;
pub const SAP_ME_MSG_START_OK: u32 = 2;
pub const SAP_ME_MSG_CHECK_SHARED_AREA: u32 = 3;

/// `sizeof(struct iwl_sap_me_msg_hdr)`: `{ type, seq_num, len }`, `__le32`.
pub const ME_MSG_HDR_LEN: usize = 12;
/// `sizeof(struct iwl_sap_me_msg_start)`: header, `__le64 shared_mem`,
/// `__le16 init_data_seq_num`, `__le16 init_notif_seq_num`,
/// `u8 supported_versions[64]`.
pub const ME_MSG_START_LEN: usize = ME_MSG_HDR_LEN + 8 + 2 + 2 + 64;
/// `sizeof(struct iwl_sap_me_msg_start_ok)`: header, two `__le16`,
/// `u8 supported_version`, `u8 reserved[3]`.
pub const ME_MSG_START_OK_LEN: usize = ME_MSG_HDR_LEN + 2 + 2 + 1 + 3;
/// `iwl_mei_rx`'s receive buffer (`u8 msg[100]`).
pub const ME_RX_BUF_LEN: usize = 100;
/// `iwl_mei_send_start`'s `init_data_seq_num` / `init_notif_seq_num`.
pub const INIT_DATA_SEQ_NUM: u16 = 0x100;
pub const INIT_NOTIF_SEQ_NUM: u16 = 0x800;

/// `enum iwl_mei_sap_version`.
pub const SAP_VERSION_3: u8 = 3;
pub const SAP_VERSION_4: u8 = 4;

/// `iwl_mei_send_start`: `SAP_ME_MSG_START` carrying the shared area's
/// bus address and the one supported version. `hdr.len` is the whole
/// message, as Linux sets it.
pub fn me_msg_start(seq: u32, shared_mem: u64, version: u8) -> [u8; ME_MSG_START_LEN] {
    let mut m = [0u8; ME_MSG_START_LEN];
    m[0..4].copy_from_slice(&SAP_ME_MSG_START.to_le_bytes());
    m[4..8].copy_from_slice(&seq.to_le_bytes());
    m[8..12].copy_from_slice(&(ME_MSG_START_LEN as u32).to_le_bytes());
    m[12..20].copy_from_slice(&shared_mem.to_le_bytes());
    m[20..22].copy_from_slice(&INIT_DATA_SEQ_NUM.to_le_bytes());
    m[22..24].copy_from_slice(&INIT_NOTIF_SEQ_NUM.to_le_bytes());
    m[24] = version;
    m
}

/// `iwl_mei_send_check_shared_area`: Linux sends a whole (zeroed)
/// `struct iwl_sap_me_msg_start` with only `type` and `seq_num` set and
/// `len` left zero.
pub fn me_msg_check_shared_area(seq: u32) -> [u8; ME_MSG_START_LEN] {
    let mut m = [0u8; ME_MSG_START_LEN];
    m[0..4].copy_from_slice(&SAP_ME_MSG_CHECK_SHARED_AREA.to_le_bytes());
    m[4..8].copy_from_slice(&seq.to_le_bytes());
    m
}

/// The `type` of an ME message, if it carries a whole header.
pub fn me_msg_type(msg: &[u8]) -> Option<u32> {
    msg.get(0..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// `iwl_mei_handle_rx_start_ok`: the version firmware chose, if the
/// message is exactly a `struct iwl_sap_me_msg_start_ok`.
pub fn start_ok_version(msg: &[u8]) -> Option<u8> {
    (msg.len() == ME_MSG_START_OK_LEN).then(|| msg[ME_MSG_HDR_LEN + 4])
}

// ── SAP messages (in the shared area) ──────────────────────────────

/// `enum iwl_sap_msg`.
pub mod msg {
    pub const PING: u16 = 1;
    pub const PONG: u16 = 2;
    pub const CSME_FILTERS: u16 = 500;
    pub const AMT_STATE: u16 = 502;
    pub const CSME_REPLY_TO_HOST_OWNERSHIP_REQ: u16 = 503;
    pub const CSME_TAKING_OWNERSHIP: u16 = 504;
    pub const TRIGGER_IP_REFRESH: u16 = 505;
    pub const CSME_CAN_RELEASE_OWNERSHIP: u16 = 506;
    pub const NIC_OWNER: u16 = 511;
    pub const CSME_CONN_STATUS: u16 = 512;
    pub const NVM: u16 = 513;
    pub const PLDR_ACK: u16 = 518;
    pub const BAND_SELECTION: u16 = 1000;
    pub const RADIO_STATE: u16 = 1001;
    pub const NIC_INFO: u16 = 1002;
    pub const HOST_ASKS_FOR_NIC_OWNERSHIP: u16 = 1003;
    pub const HOST_SUSPENDS: u16 = 1004;
    pub const HOST_RESUMES: u16 = 1005;
    pub const HOST_GOES_DOWN: u16 = 1006;
    pub const CSME_OWNERSHIP_CONFIRMED: u16 = 1007;
    pub const COUNTRY_CODE: u16 = 1008;
    pub const HOST_LINK_UP: u16 = 1009;
    pub const HOST_LINK_DOWN: u16 = 1010;
    pub const WHO_OWNS_NIC: u16 = 1011;
    pub const WIFIDR_DOWN: u16 = 1012;
    pub const WIFIDR_UP: u16 = 1013;
    pub const HOST_OWNERSHIP_CONFIRMED: u16 = 1015;
    pub const SAR_LIMITS: u16 = 1016;
    pub const GET_NVM: u16 = 1017;
    pub const PLDR: u16 = 1024;
    pub const PLDR_END: u16 = 1025;
    pub const DATA_PACKET: u16 = 2000;
    pub const CB_DATA_PACKET: u16 = 2001;
}

/// `sizeof(struct iwl_sap_hdr)`: `{ __le16 type, __le16 len, __le32 seq_num }`.
pub const SAP_HDR_LEN: usize = 8;
/// `sizeof(struct iwl_sap_msg_dw)`.
pub const SAP_MSG_DW_LEN: usize = SAP_HDR_LEN + 4;
/// `sizeof(struct iwl_sap_notif_connection_info)`.
pub const CONNECTION_INFO_LEN: usize = 4 + 32 + 4 + 4 + 1 + 1 + 2 + 6 + 2;
/// `sizeof(struct iwl_sap_notif_conn_status)`.
pub const CONN_STATUS_LEN: usize = SAP_HDR_LEN + 4 + 4 + CONNECTION_INFO_LEN;
/// `sizeof(struct iwl_sap_notif_host_link_up)`.
pub const HOST_LINK_UP_LEN: usize = SAP_HDR_LEN + CONNECTION_INFO_LEN + 1 + 1 + 2 + 6 + 2;
/// `sizeof(struct iwl_sap_notif_host_link_down)`.
pub const HOST_LINK_DOWN_LEN: usize = SAP_HDR_LEN + 1 + 2 + 1 + 4;
/// `sizeof(struct iwl_sap_notif_host_nic_info)`.
pub const NIC_INFO_LEN: usize = SAP_HDR_LEN + 6 + 6;
/// `sizeof(struct iwl_sap_notif_country_code)`.
pub const COUNTRY_CODE_LEN: usize = SAP_HDR_LEN + 2 + 1 + 1 + 4;
/// `sizeof(struct iwl_sap_notif_sar_limits)`: `__le16 [2][5]`.
pub const SAR_LIMITS_LEN: usize = SAP_HDR_LEN + 2 * 5 * 2;
/// `sizeof(struct iwl_sap_nvm)`.
pub const NVM_LEN: usize = SAP_HDR_LEN + 6 + 1 + 1 + 4 + 4 + 4 + 110 * 4;
/// `sizeof(struct iwl_sap_oob_filters)`.
pub const OOB_FILTERS_LEN: usize = 14 * 6 + 4 + 4 * 4 + 5 * 7 + 1 + 8 + 4 * 2;
/// `sizeof(struct iwl_sap_csme_filters)`: header, `__le32 mode`,
/// `u8 mac_address[6]`, `__le16 reserved`, `u8 cbfilters[1728]`, filters.
pub const CSME_FILTERS_LEN: usize = SAP_HDR_LEN + 4 + 6 + 2 + 1728 + OOB_FILTERS_LEN;
/// Offset of `filters` in `struct iwl_sap_csme_filters`.
pub const CSME_FILTERS_OOB_OFFSET: usize = SAP_HDR_LEN + 4 + 6 + 2 + 1728;
/// `sizeof(struct iwl_sap_cb_data)` (without the flexible payload).
pub const CB_DATA_LEN: usize = SAP_HDR_LEN + 7 * 4 + 4 + 4 + 4;
/// `CB_TX_DHCP_FILT_IDX`.
pub const CB_TX_DHCP_FILT_IDX: u32 = 30;
/// `sizeof(struct iwl_sap_pldr_data)`.
pub const PLDR_LEN: usize = SAP_HDR_LEN + 4;
/// `sizeof(struct iwl_sap_pldr_end_data)` and `_ack_data`.
pub const PLDR_END_LEN: usize = SAP_HDR_LEN + 8;
pub const PLDR_ACK_LEN: usize = SAP_HDR_LEN + 8;

/// `enum iwl_sap_nic_owner`.
pub const SAP_NIC_OWNER_HOST: u32 = 1;
pub const SAP_NIC_OWNER_ME: u32 = 2;
/// `enum iwl_sap_radio_state_bitmap`.
pub const SAP_SW_RFKILL_DEASSERTED: u32 = 1 << 0;
pub const SAP_HW_RFKILL_DEASSERTED: u32 = 1 << 1;
/// `enum iwl_sap_notif_link_down_type`.
pub const HOST_LINK_DOWN_TYPE_TEMPORARY: u8 = 1;
/// `enum iwl_sap_pldr_status`.
pub const SAP_PLDR_STATUS_SUCCESS: u32 = 0;
pub const SAP_PLDR_STATUS_FAILURE: u32 = 1;

/// `enum iwl_mei_pairwise_cipher` (values dictated by the CSME API).
pub mod cipher {
    pub const NONE: u8 = 0;
    pub const TKIP: u8 = 2;
    pub const CCMP: u8 = 4;
    pub const GCMP: u8 = 8;
    pub const GCMP_256: u8 = 9;
}

/// `enum iwl_mei_akm_auth`.
pub mod akm {
    pub const OPEN: u8 = 0;
    pub const RSNA: u8 = 6;
    pub const RSNA_PSK: u8 = 7;
    pub const SAE: u8 = 9;
}

/// A SAP message header as read from a queue.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SapHdr {
    pub ty: u16,
    /// Payload length (header not included).
    pub len: u16,
    pub seq: u32,
}

impl SapHdr {
    pub fn parse(b: &[u8]) -> Option<Self> {
        let b = b.get(..SAP_HDR_LEN)?;
        Some(Self {
            ty: u16::from_le_bytes([b[0], b[1]]),
            len: u16::from_le_bytes([b[2], b[3]]),
            seq: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        })
    }
}

/// A SAP message of `total` bytes (header included) with `type` set and
/// `len = total - sizeof(hdr)`; the sequence number is stamped at send.
pub fn sap_msg(ty: u16, total: usize) -> Vec<u8> {
    let mut m = alloc::vec![0u8; total];
    m[0..2].copy_from_slice(&ty.to_le_bytes());
    m[2..4].copy_from_slice(&((total - SAP_HDR_LEN) as u16).to_le_bytes());
    m
}

/// A `struct iwl_sap_msg_dw` carrying `val`.
pub fn sap_msg_dw(ty: u16, val: u32) -> Vec<u8> {
    let mut m = sap_msg(ty, SAP_MSG_DW_LEN);
    m[8..12].copy_from_slice(&val.to_le_bytes());
    m
}

/// The `__le32` at `off` of a message.
pub fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// `struct iwl_mei_conn_info`: CSME's connection (from
/// `SAP_MSG_NOTIF_CSME_CONN_STATUS`) or the host's (for
/// `SAP_MSG_NOTIF_HOST_LINK_UP`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnInfo {
    /// Link protection state (CSME's status only).
    pub lp_state: u8,
    /// [`akm`] value.
    pub auth_mode: u8,
    pub ssid_len: u8,
    pub channel: u8,
    pub band: u8,
    /// [`cipher`] value.
    pub pairwise_cipher: u8,
    pub bssid: [u8; 6],
    pub ssid: [u8; 32],
}

impl ConnInfo {
    /// The SSID bytes.
    pub fn ssid(&self) -> &[u8] {
        &self.ssid[..usize::from(self.ssid_len).min(32)]
    }

    /// `struct iwl_sap_notif_connection_info` (lp_state is not on the wire).
    pub fn encode(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&u32::from(self.ssid_len).to_le_bytes());
        out[4..36].copy_from_slice(&self.ssid);
        out[36..40].copy_from_slice(&u32::from(self.auth_mode).to_le_bytes());
        out[40..44].copy_from_slice(&u32::from(self.pairwise_cipher).to_le_bytes());
        out[44] = self.channel;
        out[45] = self.band;
        out[48..54].copy_from_slice(&self.bssid);
    }
}

/// `iwl_mei_handle_conn_status`: the CSME connection, or `None` when the
/// SSID length exceeds 32 (Linux drops the message).
pub fn parse_conn_status(m: &[u8]) -> Option<ConnInfo> {
    if m.len() < CONN_STATUS_LEN {
        return None;
    }
    let ci = &m[SAP_HDR_LEN + 8..];
    let ssid_len = le32(ci, 0);
    if ssid_len > 32 {
        return None;
    }
    let mut info = ConnInfo {
        // The struct fields are u8: Linux truncates the le32s.
        lp_state: le32(m, SAP_HDR_LEN) as u8,
        ssid_len: ssid_len as u8,
        auth_mode: le32(ci, 36) as u8,
        pairwise_cipher: le32(ci, 40) as u8,
        channel: ci[44],
        band: ci[45],
        ..ConnInfo::default()
    };
    info.ssid[..ssid_len as usize].copy_from_slice(&ci[4..4 + ssid_len as usize]);
    info.bssid.copy_from_slice(&ci[48..54]);
    Some(info)
}

/// `struct iwl_mei_colloc_info`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CollocInfo {
    pub channel: u8,
    pub bssid: [u8; 6],
}

/// `iwl_mei_host_associated`'s `SAP_MSG_NOTIF_HOST_LINK_UP`.
pub fn host_link_up(conn: &ConnInfo, colloc: Option<&CollocInfo>) -> Vec<u8> {
    let mut m = sap_msg(msg::HOST_LINK_UP, HOST_LINK_UP_LEN);
    conn.encode(&mut m[SAP_HDR_LEN..SAP_HDR_LEN + CONNECTION_INFO_LEN]);
    if let Some(c) = colloc {
        let o = SAP_HDR_LEN + CONNECTION_INFO_LEN;
        m[o] = c.channel;
        m[o + 1] = if c.channel <= 14 { 0 } else { 1 };
        m[o + 4..o + 10].copy_from_slice(&c.bssid);
    }
    m
}

/// `iwl_mei_host_disassociated`'s `SAP_MSG_NOTIF_HOST_LINK_DOWN`.
pub fn host_link_down() -> Vec<u8> {
    let mut m = sap_msg(msg::HOST_LINK_DOWN, HOST_LINK_DOWN_LEN);
    m[SAP_HDR_LEN] = HOST_LINK_DOWN_TYPE_TEMPORARY;
    m
}

/// `SAP_MSG_NOTIF_NIC_INFO`.
pub fn nic_info(mac: &[u8; 6], nvm_mac: &[u8; 6]) -> Vec<u8> {
    let mut m = sap_msg(msg::NIC_INFO, NIC_INFO_LEN);
    m[8..14].copy_from_slice(mac);
    m[14..20].copy_from_slice(nvm_mac);
    m
}

/// `SAP_MSG_NOTIF_COUNTRY_CODE`.
pub fn country_code(mcc: u16) -> Vec<u8> {
    let mut m = sap_msg(msg::COUNTRY_CODE, COUNTRY_CODE_LEN);
    m[8..10].copy_from_slice(&mcc.to_le_bytes());
    m
}

/// `SAP_MSG_NOTIF_SAR_LIMITS`: `sar_chain_info_table[2][5]`, chain-major.
pub fn sar_limits(table: &[u16; 10]) -> Vec<u8> {
    let mut m = sap_msg(msg::SAR_LIMITS, SAR_LIMITS_LEN);
    for (i, v) in table.iter().enumerate() {
        m[8 + 2 * i..10 + 2 * i].copy_from_slice(&v.to_le_bytes());
    }
    m
}

/// `iwl_mei_set_rfkill_state`'s `SAP_MSG_NOTIF_RADIO_STATE` value.
pub const fn radio_state(hw_rfkill: bool, sw_rfkill: bool) -> u32 {
    let mut v = 0;
    if !sw_rfkill {
        v |= SAP_SW_RFKILL_DEASSERTED;
    }
    if !hw_rfkill {
        v |= SAP_HW_RFKILL_DEASSERTED;
    }
    v
}

/// `SAP_MSG_NOTIF_PLDR` (version 0, as Linux leaves it).
pub fn pldr() -> Vec<u8> {
    sap_msg(msg::PLDR, PLDR_LEN)
}

/// `iwl_mei_alive_notif`'s `SAP_MSG_NOTIF_PLDR_END`.
pub fn pldr_end(success: bool) -> Vec<u8> {
    let mut m = sap_msg(msg::PLDR_END, PLDR_END_LEN);
    let status = if success {
        SAP_PLDR_STATUS_SUCCESS
    } else {
        SAP_PLDR_STATUS_FAILURE
    };
    m[12..16].copy_from_slice(&status.to_le_bytes());
    m
}

/// `struct iwl_mei_nvm`: the NVM CSME hands the host when CSME owns the
/// device (`SAP_MSG_NOTIF_NVM`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nvm {
    pub hw_addr: [u8; 6],
    pub n_hw_addrs: u8,
    pub radio_cfg: u32,
    /// `enum iwl_mei_nvm_caps`.
    pub caps: u32,
    pub nvm_version: u32,
    pub channels: [u32; 110],
}

/// `MEI_NVM_CAPS_LARI_SUPPORT` / `MEI_NVM_CAPS_11AX_SUPPORT`.
pub const MEI_NVM_CAPS_LARI_SUPPORT: u32 = 1 << 0;
pub const MEI_NVM_CAPS_11AX_SUPPORT: u32 = 1 << 1;

/// `iwl_mei_handle_nvm`.
pub fn parse_nvm(m: &[u8]) -> Option<Box<Nvm>> {
    if m.len() < NVM_LEN {
        return None;
    }
    let mut nvm = Box::new(Nvm {
        hw_addr: [0; 6],
        n_hw_addrs: m[14],
        radio_cfg: le32(m, 16),
        caps: le32(m, 20),
        nvm_version: le32(m, 24),
        channels: [0; 110],
    });
    nvm.hw_addr.copy_from_slice(&m[8..14]);
    for (i, c) in nvm.channels.iter_mut().enumerate() {
        *c = le32(m, 28 + 4 * i);
    }
    Some(nvm)
}

// ── The shared area (main.c) ───────────────────────────────────────

/// `SAP_CONTROL_BLOCK_ID`: "SAP!".
pub const SAP_CONTROL_BLOCK_ID: u32 = 0x2150_4153;
/// `sizeof(struct iwl_sap_shared_mem_ctrl_blk)`: `sap_id`, `size`, two
/// `struct iwl_sap_dir { reserved, q_ctrl_blk[2] { wr_ptr, rd_ptr, size } }`.
pub const CTRL_BLK_LEN: usize = 4 + 4 + 2 * (4 + 2 * 12);
pub const SAP_H2M_DATA_Q_SZ: u32 = 48256;
pub const SAP_M2H_DATA_Q_SZ: u32 = 24128;
pub const SAP_H2M_NOTIF_Q_SZ_VER3: u32 = 2240;
pub const SAP_H2M_NOTIF_Q_SZ_VER4: u32 = 32768;
pub const SAP_M2H_NOTIF_Q_SZ: u32 = 62720;
/// `HBM_DMA_BUF_ID_WLAN`.
pub const HBM_DMA_BUF_ID_WLAN: u8 = 1;
const PAGE: usize = 4096;

/// `enum iwl_sap_dir_idx` / `enum iwl_sap_q_idx`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Dir {
    HostToMe = 0,
    MeToHost = 1,
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Queue {
    Notif = 0,
    Data = 1,
}

/// The host-to-ME notification queue size of a SAP version.
pub const fn h2m_notif_q_size(version: u8) -> u32 {
    if version == SAP_VERSION_3 {
        SAP_H2M_NOTIF_Q_SZ_VER3
    } else {
        SAP_H2M_NOTIF_Q_SZ_VER4
    }
}

/// `q_ctrl_blk[queue].size` of `dir` for a SAP version.
pub const fn q_size(version: u8, dir: Dir, queue: Queue) -> u32 {
    match (dir, queue) {
        (Dir::HostToMe, Queue::Data) => SAP_H2M_DATA_Q_SZ,
        (Dir::HostToMe, Queue::Notif) => h2m_notif_q_size(version),
        (Dir::MeToHost, Queue::Data) => SAP_M2H_DATA_Q_SZ,
        (Dir::MeToHost, Queue::Notif) => SAP_M2H_NOTIF_Q_SZ,
    }
}

/// `_IWL_MEI_SAP_SHARED_MEM_SZ_VER{3,4}` rounded up to a page
/// (`iwl_mei_alloc_mem_for_version`).
pub const fn shared_mem_size(version: u8) -> usize {
    let raw = CTRL_BLK_LEN
        + (SAP_H2M_DATA_Q_SZ + h2m_notif_q_size(version) + SAP_M2H_DATA_Q_SZ + SAP_M2H_NOTIF_Q_SZ)
            as usize
        + 4;
    raw.div_ceil(PAGE) * PAGE
}

/// Offset of `dir[dir].q_ctrl_blk[queue]` in the control block.
pub const fn q_ctrl_offset(dir: Dir, queue: Queue) -> usize {
    8 + dir as usize * 28 + 4 + queue as usize * 12
}

/// `iwl_mei_init_shared_mem`'s queue heads: the queues follow the
/// control block in `[dir][queue]` order — host-to-ME notif, host-to-ME
/// data, ME-to-host notif, ME-to-host data — and the "SAP!" trailer
/// follows the last.
pub const fn q_head_offset(version: u8, dir: Dir, queue: Queue) -> usize {
    let mut off = CTRL_BLK_LEN;
    let order = [
        (Dir::HostToMe, Queue::Notif),
        (Dir::HostToMe, Queue::Data),
        (Dir::MeToHost, Queue::Notif),
        (Dir::MeToHost, Queue::Data),
    ];
    let mut i = 0;
    while i < order.len() {
        let (d, q) = order[i];
        if d as usize == dir as usize && q as usize == queue as usize {
            return off;
        }
        off += q_size(version, d, q) as usize;
        i += 1;
    }
    off
}

/// Offset of the trailing `SAP_CONTROL_BLOCK_ID`.
pub const fn trailer_offset(version: u8) -> usize {
    q_head_offset(version, Dir::MeToHost, Queue::Data) + SAP_M2H_DATA_Q_SZ as usize
}
