// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! P2P group roles on the physical BSS0 owner. mac80211 runs P2P_CLIENT as a
//! STATION vif and P2P_GO as an AP vif with `vif->p2p` set
//! (`ieee80211_setup_sdata`); CONNAC2 changes only the BSS-basic connection
//! type (`mt76_connac_mcu_uni_add_bss`) and keeps every peer/key/data owner.
use super::*;
use crate::mt7921::p2p_wire::{group_bss, Network};

const INFRA_STA: [u8; 4] = [1, 0, 1, 0];
const INFRA_AP: [u8; 4] = [2, 0, 1, 0];
const P2P_GC: [u8; 4] = [1, 0, 2, 0];
const P2P_GO: [u8; 4] = [2, 0, 2, 0];

/// UNI BSS-basic requests (tag 0) among native unified BSS_INFO commands.
fn basic_bss(frames: &[(bool, Vec<u8>)]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|(_, frame)| uni(frame, 2))
        .filter(|body| body.len() >= 36 && body[4..6] == [0, 0])
        .map(<[u8]>::to_vec)
        .collect()
}

fn wire() -> Result<(), &'static str> {
    let mut station = [0u8; 36];
    station[12..16].copy_from_slice(&INFRA_STA);
    let mut ap = [0u8; 44];
    ap[12..16].copy_from_slice(&INFRA_AP);
    let (mut gc, mut go) = (station, ap);
    if group_bss(&mut gc, Network::P2p).is_err()
        || group_bss(&mut go, Network::P2p).is_err()
        || gc[12..16] != P2P_GC
        || go[12..16] != P2P_GO
        || gc[..12] != station[..12]
        || gc[16..] != station[16..]
    {
        return Err("P2P client/GO did not change exactly the BSS-basic connection type");
    }
    let (mut sta_infra, mut ap_infra) = (station, ap);
    if group_bss(&mut sta_infra, Network::Infrastructure).is_err()
        || group_bss(&mut ap_infra, Network::Infrastructure).is_err()
        || sta_infra != station
        || ap_infra != ap
    {
        return Err("infrastructure role changed its BSS-basic request");
    }
    // A non-basic TLV, an already-retargeted or P2P-device record and a
    // truncated request are builder mismatches, never patched.
    let mut other = station;
    other[4] = 2;
    let mut device = station;
    device[12..16].copy_from_slice(&P2P_GO);
    if group_bss(&mut other, Network::P2p).is_ok()
        || group_bss(&mut gc, Network::P2p).is_ok()
        || group_bss(&mut device, Network::Infrastructure).is_ok()
        || group_bss(&mut station[..20], Network::P2p).is_ok()
    {
        return Err("BSS role retarget accepted a non-infrastructure BSS-basic record");
    }
    Ok(())
}
fn mt76_p2p_group_bss_connection_type_matches_connac2() -> TestResult {
    wire().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_group_bss_connection_type_matches_connac2
);

fn client() -> Result<(), &'static str> {
    for secure in [false, true] {
        for network in [Network::Infrastructure, Network::P2p] {
            let (mut session, bss) = super::super::super::ht20_tests::prepared(6, secure);
            let security = if secure {
                crate::mt7921::association::Security::Wpa2Psk { psk: [0x55; 32] }
            } else {
                crate::mt7921::association::Security::Open
            };
            let expected = if network == Network::P2p {
                P2P_GC
            } else {
                INFRA_STA
            };
            let before = session.backend.frames.len();
            run(Box::pin(session.associate_station_as(
                &bss,
                b"narf",
                security,
                test_permission(),
                &[],
                network,
            )))
            .map_err(|_| "P2P client actual Open/WPA2 association")?;
            if !matches!(session.state, State::Associated { .. })
                || session.station.network != network
            {
                return Err("P2P client did not retain the station association/key owner");
            }
            let joined = basic_bss(&session.backend.frames[before..]);
            // uni_add_dev's initial STATION BSS is INFRA_STA even for P2P
            // (Linux connac_mcu.c:1258..1260). Only subsequent uni_add_bss
            // records select P2P_GC from vif->p2p (1672..1677).
            let initial = [
                0, 0, 0, 0, 0, 0, 32, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 19, 0, 0,
                0, 0, 0, 19, 0, 0, 0, 0, 0,
            ];
            if joined.len() != 3
                || joined[0] != initial
                || joined[1..].iter().any(|body| body[12..16] != expected)
            {
                return Err("P2P client BSS-basic records used the wrong connection type");
            }
            // mt76_connac_mcu_sta_basic_tlv keeps INFRA_AP for the GO peer
            // on CONNAC2 (`vif->p2p && !is_connac2`).
            let peers: Vec<_> = session.backend.frames[before..]
                .iter()
                .filter_map(|(_, frame)| uni(frame, 3))
                .filter(|body| body.len() >= 16 && body[1] == 1 && body[8..10] == [0, 0])
                .collect();
            if peers.is_empty() || peers.iter().any(|body| body[12..16] != INFRA_AP) {
                return Err("P2P client changed the CONNAC2 peer STA_REC connection type");
            }
            let middle = session.backend.frames.len();
            run(Box::pin(session.disassociate_station()))
                .map_err(|_| "P2P client disassociation")?;
            let left = basic_bss(&session.backend.frames[middle..]);
            if !matches!(session.state, State::ScanReady(_))
                || session.station.network != Network::Infrastructure
                || !left
                    .iter()
                    .any(|body| body[16] == 1 && body[12..16] == expected)
                || left.iter().any(|body| body[12..16] != expected)
            {
                return Err("P2P client teardown did not retire its own role BSS");
            }
        }
    }
    Ok(())
}
fn mt76_p2p_client_role_reuses_station_peer_key_data_owner() -> TestResult {
    client().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_client_role_reuses_station_peer_key_data_owner
);

fn owner() -> Result<(), &'static str> {
    let (mut session, binding, source) = super::concrete()?;
    let own = binding.iface.mac();
    binding
        .iface
        .set_iftype(9)
        .map_err(|_| "down AP interface to P2P_GO")?;
    if binding.iface.current_iftype() != 9 || !binding.iface.ap_role() {
        return Err("P2P_GO was not an AP-role interface");
    }
    narf_net::iface::set_link_state(binding.iface.name(), true);
    let authority = super::bound(&binding, &source)?;
    if authority.mode() != 9 {
        return Err("START authority was not bound to P2P_GO");
    }
    let before = session.backend.frames.len();
    if super::execute(
        &mut session,
        &binding,
        authority,
        boot_ap::Request::Start(Box::new((
            config(own),
            narf_wireless::ApStartSettings::default(),
        ))),
    ) != Ok(boot_ap::Reply::Done)
    {
        return Err("P2P GO retained START/native host commit");
    }
    let started = basic_bss(&session.backend.frames[before..]);
    if !binding.iface.link_up()
        || binding.iface.rx_ring().lock().is_none()
        || session
            .ap_owner
            .as_ref()
            .is_none_or(|owner| owner.plan.network != Network::P2p)
        || !started.iter().any(|body| body[8] == 1)
        || started.iter().any(|body| body[12..16] != P2P_GO)
    {
        return Err("P2P GO did not publish the AP owner with the GO BSS type");
    }
    // The GO beacon/peer/key owner is the AP one: its BMC WTBL is unchanged.
    if !session.backend.frames[before..]
        .iter()
        .filter_map(|(_, frame)| uni(frame, 3))
        .any(|body| body.get(1) == Some(&19))
    {
        return Err("P2P GO did not install the AP BMC WTBL");
    }
    if binding.iface.set_iftype(3) != Err(WirelessError::Busy) {
        return Err("live P2P GO changed role under its native BSS");
    }
    narf_net::iface::set_link_state(binding.iface.name(), false);
    let middle = session.backend.frames.len();
    let fresh = Arc::new(Source::new());
    if super::execute(
        &mut session,
        &binding,
        super::bound(&binding, &fresh)?,
        boot_ap::Request::Stop,
    ) != Ok(boot_ap::Reply::Done)
        || session.ap_owner.is_some()
    {
        return Err("P2P GO STOP did not retire the native BSS");
    }
    let stopped = basic_bss(&session.backend.frames[middle..]);
    if stopped.iter().any(|body| body[12..16] != P2P_GO) {
        return Err("P2P GO teardown used the infrastructure AP BSS type");
    }
    binding
        .iface
        .set_iftype(8)
        .map_err(|_| "stopped P2P GO did not release the P2P client transition")?;
    if !binding.iface.station_role() || binding.iface.ap_role() {
        return Err("P2P_CLIENT was not a station-role interface");
    }
    binding
        .iface
        .set_iftype(2)
        .map_err(|_| "P2P client did not return to STATION")?;
    Ok(())
}
fn mt76_p2p_go_role_reuses_ap_owner_with_go_bss() -> TestResult {
    super::observed(owner())
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_go_role_reuses_ap_owner_with_go_bss
);

/// Per-vif native identity for a concurrent group interface. Linux
/// `mt7921_add_interface` gives vif idx its own OMAC/HW BSS/WMM set and BMC
/// WCID 19 - idx; `mt76_connac_mcu_alloc_sta_req` stamps `bss_idx` and
/// `muar_idx`; `mt76_connac_mcu_uni_add_bss` the BSS indices and BMC WCID;
/// `mt76_connac2_mac_write_txwi` the TXD OWN_MAC and WMM queue. The HOME
/// identity reproduces the historical BSS0/WCID1/WCID19 bytes exactly.
fn vif_link() -> Result<(), &'static str> {
    use crate::mt7921::{
        ap_wire, association as assoc, packet_tx,
        vif_slots::{Link, Vif},
    };
    let peer = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let own = [0x02, 0x66, 0x77, 0x88, 0x99, 0xaa];
    let vif = Vif::new(1).map_err(|_| "vif 1")?;
    let link = Link::new(vif, 2).map_err(|_| "link 1/2")?;
    if Link::new(vif, 0).is_ok() || Link::new(vif, 15).is_ok() || Link::new(vif, 14).is_err() {
        return Err("peer WCID admission differs from mt76_wcid_alloc(MT792x_WTBL_STA)");
    }
    // HOME stays byte-identical to the historical single-vif builders.
    let home_group = assoc::group_record(peer, 1).map_err(|_| "home group")?;
    if home_group[..8] != [0, 19, 1, 0, 1, 0xe, 0, 0]
        || assoc::disconnect_record(peer)[..8] != [0, 1, 2, 0, 1, 0, 0, 0]
        || assoc::group_disconnect_record()[..8] != [0, 19, 1, 0, 1, 0xe, 0, 0]
        || ap_wire::group()[..8] != [0, 19, 1, 0, 1, 0xe, 0, 0]
    {
        return Err("HOME records left BSS0/WCID1/WCID19");
    }
    // A second vif changes exactly its header/index fields.
    let group = assoc::group_record_on(link, peer, 1).map_err(|_| "vif group")?;
    let mut expect = home_group.clone();
    expect[0] = 1;
    expect[1] = 18;
    expect[12] = 18; // WTBL request WCID
    if group != expect {
        return Err("vif BMC record differs beyond bss_idx/BMC WCID");
    }
    let gone = assoc::disconnect_record_on(link, peer);
    let mut expect = assoc::disconnect_record(peer);
    expect[0] = 1;
    expect[1] = 2;
    expect[5] = 1;
    let wtbl = expect.len() - 12;
    expect[wtbl + 4] = 2;
    if gone != expect {
        return Err("vif disconnect differs beyond bss/peer/MUAR");
    }
    let mut expect = assoc::group_disconnect_record();
    expect[0] = 1;
    expect[1] = 18;
    expect[12] = 18;
    if assoc::group_disconnect_record_on(link) != expect {
        return Err("vif BMC disconnect differs beyond bss/BMC");
    }
    // Per-vif WTBL keys: only this vif's peer (key 0) and BMC (GTKs).
    let key = [0x5a; 16];
    if assoc::key_record_on(link, 1, 0, Some(&key)).is_ok()
        || assoc::key_record_on(link, 19, 1, Some(&key)).is_ok()
        || assoc::key_record_on(link, 2, 1, Some(&key)).is_ok()
    {
        return Err("vif key reached another vif's WTBL");
    }
    let pairwise = assoc::key_record_on(link, 2, 0, Some(&key)).map_err(|_| "vif PTK")?;
    let group_key = assoc::key_record_on(link, 18, 2, Some(&key)).map_err(|_| "vif GTK")?;
    let mut home_ptk = assoc::key_record(1, 0, Some(&key)).map_err(|_| "home PTK")?;
    let mut home_gtk = assoc::key_record(19, 2, Some(&key)).map_err(|_| "home GTK")?;
    home_ptk[..2].copy_from_slice(&[1, 2]);
    home_ptk[5] = 1;
    home_gtk[..2].copy_from_slice(&[1, 18]);
    if pairwise != home_ptk || group_key != home_gtk {
        return Err("vif key records differ beyond bss/WCID/MUAR");
    }
    let igtk = assoc::igtk_record_on(link, 1, &key, &key).map_err(|_| "vif IGTK")?;
    let mut home_igtk = assoc::igtk_record(1, &key, &key).map_err(|_| "home IGTK")?;
    home_igtk[..2].copy_from_slice(&[1, 18]);
    if igtk != home_igtk {
        return Err("vif IGTK differs beyond bss/BMC");
    }
    // UNI BSS for station and AP vifs.
    let bss = crate::mt7921::firmware_transport::ScanBss {
        bssid: peer,
        ssid: b"DIRECT-xy".to_vec(),
        channel: 6,
        band: None,
        signal_dbm: Some(-50),
        capability: 1,
        beacon_interval: 100,
        information_elements: Vec::new(),
    };
    let mut home = assoc::bss_record(&bss, true).map_err(|_| "home BSS")?;
    let record = assoc::bss_record_on(link, &bss, true).map_err(|_| "vif BSS")?;
    if home[0] != 0 || home[9..11] != [0, 0] || home[17] != 0 || home[24..26] != [19, 0] {
        return Err("HOME station BSS left BSS0/OMAC0/WMM0/BMC19");
    }
    home[0] = 1;
    home[9] = 1;
    home[10] = 1;
    home[17] = 1;
    home[24] = 18;
    home[30] = 18;
    if record != home {
        return Err("vif station BSS differs beyond its indices/BMC");
    }
    let mut home = ap_wire::bss(own, 100, 2, false, true, true).map_err(|_| "home AP BSS")?;
    let record = ap_wire::bss_on(vif, own, 100, 2, false, true, true).map_err(|_| "vif AP")?;
    let (_, slot) = vif.device_payloads(own, true, true).map_err(|_| "slot")?;
    home[0] = 1;
    home[9] = 1;
    home[10] = 1;
    home[17] = 1;
    home[24] = 18;
    home[30] = 18;
    if record != home || record[..12] != slot[..12] || record[17] != slot[17] {
        return Err("vif AP BSS differs from Linux uni_add_bss indices");
    }
    let mut home = ap_wire::group();
    home[..2].copy_from_slice(&[1, 18]);
    home[12] = 18;
    if ap_wire::group_on(vif) != home {
        return Err("vif AP BMC differs beyond bss/BMC");
    }
    let station = ap_wire::PeerRecord {
        mac: peer,
        wcid: 3,
        aid: 1,
        newly: true,
        qos: true,
        five_ghz: false,
        rates: 0x0fff,
        basic_rates: 0x000f,
    };
    let mut home = ap_wire::peer(ap_wire::PeerRecord { ..station }).map_err(|_| "home peer")?;
    let record = ap_wire::peer_on(vif, station).map_err(|_| "vif peer")?;
    if home[0] != 0 || home[5] != 0 {
        return Err("HOME AP peer left BSS0/MUAR0");
    }
    home[0] = 1;
    home[5] = 1;
    // header 8 + BASIC 20 + PHY 12 + RA 16 + STATE 12 + WTBL 12.
    let generic = 80;
    if home[generic..generic + 4] != [0, 0, 20, 0] {
        return Err("AP peer WTBL generic offset");
    }
    home[generic + 10] = 1;
    if record != home {
        return Err("vif AP peer differs beyond bss/MUAR");
    }
    // Beacon offload: bss_idx header and embedded TXD1 OWN_MAC only.
    let mut frame = vec![0; 42];
    frame[0] = 0x80;
    frame[4..10].fill(0xff);
    frame[36..38].copy_from_slice(&[5, 4]);
    let rate = crate::mt7921::association::LegacyRate::ONE_MBPS;
    let mut home = ap_wire::beacon(&frame, 36, None, rate).map_err(|_| "home beacon")?;
    let record = ap_wire::beacon_on(vif, &frame, 36, None, rate).map_err(|_| "vif beacon")?;
    if home[0] != 0 || home[25] & 0x3f != 0 {
        return Err("HOME beacon left BSS0/OMAC0");
    }
    home[0] = 1;
    home[25] |= 1; // TXD1 bits 24..=29 = omac_idx 1.
    if record != home {
        return Err("vif beacon differs beyond bss/OWN_MAC");
    }
    // AP data TXD: group data rides the vif's own BMC WCID (18 on vif 1),
    // never another vif's; the TXD differs only in OWN_MAC and WMM set.
    use crate::mt7921::firmware_transport::ap_packet::{descriptor, descriptor_on};
    let mut group = vec![0; 40];
    group[..2].copy_from_slice(&[0x08, 2]);
    group[4..10].fill(0xff);
    let mut home = descriptor(&group, 0x1000, 1, 19, rate).map_err(|_| "home group TXD")?;
    let record = descriptor_on(vif, &group, 0x1000, 1, 18, rate).map_err(|_| "vif group TXD")?;
    if descriptor_on(vif, &group, 0x1000, 1, 19, rate).is_ok()
        || descriptor(&group, 0x1000, 1, 18, rate).is_ok()
    {
        return Err("AP group data accepted another vif's BMC WCID");
    }
    let queue = u32::from_le_bytes(home[..4].try_into().unwrap()) >> 25;
    home[4] = 18; // TXD1 WLAN_IDX.
    home[7] |= 1; // OWN_MAC 1.
    if queue < 4 {
        let word0 = u32::from_le_bytes(home[..4].try_into().unwrap()) + (4 << 25);
        home[..4].copy_from_slice(&word0.to_le_bytes());
    }
    if record != home {
        return Err("vif AP TXD differs beyond WCID/OWN_MAC/WMM");
    }
    // TXD: HOME no-op; vif 1 OWN_MAC 1 and WMM set 1 on AC queues only.
    let frame = [0u8; 60];
    let mut ethernet = frame;
    ethernet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let base =
        packet_tx::ethernet_tid(&ethernet, 0x1000, 7, 2, false, 0).map_err(|_| "data TXD")?;
    let mut home = base;
    packet_tx::on_vif(&mut home, Vif::HOME).map_err(|_| "home TXD")?;
    let mut data = base;
    packet_tx::on_vif(&mut data, vif).map_err(|_| "vif TXD")?;
    let w0 = |b: &[u8; 64]| u32::from_le_bytes(b[0..4].try_into().unwrap());
    let w1 = |b: &[u8; 64]| u32::from_le_bytes(b[4..8].try_into().unwrap());
    if home != base
        || w0(&data) >> 25 != 4 + (w0(&base) >> 25)
        || w1(&data) != w1(&base) | 1 << 24
        || data[8..] != base[8..]
        || packet_tx::on_vif(&mut data, vif).is_ok()
    {
        return Err("data TXD OWN_MAC/WMM queue differ from mt76_connac2_mac_write_txwi");
    }
    let mut management = frame;
    management[0] = 0xd0; // action
    management[4..10].copy_from_slice(&peer);
    let base = packet_tx::management(
        &management,
        0x1000,
        8,
        2,
        crate::mt7921::association::LegacyRate::ONE_MBPS,
    )
    .map_err(|_| "management TXD")?;
    let mut altx = base;
    packet_tx::on_vif(&mut altx, vif).map_err(|_| "vif ALTX")?;
    if w0(&altx) != w0(&base) || w1(&altx) != w1(&base) | 1 << 24 {
        return Err("ALTX0 queue was retargeted to a WMM set");
    }
    Ok(())
}
fn mt76_p2p_vif_link_records_match_connac2() -> TestResult {
    vif_link().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_vif_link_records_match_connac2
);

fn backend_link() -> Result<(), &'static str> {
    use crate::mt7921::{
        packet_tx,
        vif_slots::{Link, Vif},
    };
    // Station data TXD: HOME is the historical WCID 1 / OMAC0 / WMM0 bytes
    // for every descriptor variant; a group link changes only TXD0 Q_IDX
    // (AC queues), TXD1 WLAN_IDX and TXD1 OWN_MAC.
    let mut ethernet = [0u8; 60];
    ethernet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let group = Link::new(Vif::new(1).map_err(|_| "vif")?, 2).map_err(|_| "link")?;
    for (tid, aggregated) in [
        (None, false),
        (Some(0), false),
        (Some(5), false),
        (Some(6), true),
    ] {
        let legacy = match tid {
            None => packet_tx::ethernet(&ethernet, 0x1000, 7, 1, true),
            Some(tid) if aggregated => {
                packet_tx::ethernet_tid_aggregated(&ethernet, 0x1000, 7, 1, true, tid)
            }
            Some(tid) => packet_tx::ethernet_tid(&ethernet, 0x1000, 7, 1, true, tid),
        }
        .map_err(|_| "legacy data TXD")?;
        let home = packet_tx::station_data(Link::HOME, &ethernet, 0x1000, 7, true, tid, aggregated)
            .map_err(|_| "home data TXD")?;
        if home != legacy {
            return Err("HOME station data TXD changed bytes");
        }
        let data = packet_tx::station_data(group, &ethernet, 0x1000, 7, true, tid, aggregated)
            .map_err(|_| "group data TXD")?;
        let w0 = |b: &[u8; 64]| u32::from_le_bytes(b[0..4].try_into().unwrap());
        let w1 = |b: &[u8; 64]| u32::from_le_bytes(b[4..8].try_into().unwrap());
        if w0(&data) >> 25 != 4 + (w0(&legacy) >> 25)
            || w1(&data) != (w1(&legacy) & !0x3ff) | 2 | 1 << 24
            || data[8..] != legacy[8..]
        {
            return Err("group data TXD differs beyond WCID/OWN_MAC/WMM");
        }
    }
    if packet_tx::station_data(Link::HOME, &ethernet, 0x1000, 7, true, None, true).is_ok() {
        return Err("non-QoS aggregated data TXD accepted");
    }
    // The session's station owner hands its own link to every Backend TX:
    // a home association and data exchange only ever reach vif 0.
    let (mut session, bss) = super::super::super::ht20_tests::prepared(6, true);
    run(Box::pin(session.associate_station_as(
        &bss,
        b"narf",
        crate::mt7921::association::Security::Wpa2Psk { psk: [0x55; 32] },
        test_permission(),
        &[],
        Network::P2p,
    )))
    .map_err(|_| "client association")?;
    if session.backend.tx_vifs.is_empty() || session.backend.tx_vifs.iter().any(|&v| v != 0) {
        return Err("home station TX left the HOME vif");
    }
    Ok(())
}
fn mt76_p2p_backend_tx_carries_link() -> TestResult {
    backend_link().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_backend_tx_carries_link
);

fn station_vif_records() -> Result<(), &'static str> {
    use crate::mt7921::{firmware_transport::scan, vif_slots::Vif};
    let own = [0x02, 0x66, 0x77, 0x88, 0x99, 0xaa];
    // HOME: the historical unassociated station BSS / DEV_INFO bytes.
    for active in [false, true] {
        let mut legacy = [0u8; 36];
        legacy[6..8].copy_from_slice(&32u16.to_le_bytes());
        legacy[8] = u8::from(active);
        legacy[12..16].copy_from_slice(&0x10001u32.to_le_bytes());
        legacy[16] = 1;
        legacy[24..26].copy_from_slice(&19u16.to_le_bytes());
        legacy[30..32].copy_from_slice(&19u16.to_le_bytes());
        if scan::station_bss_record_on(Vif::HOME, active) != legacy
            || scan::station_bss_record(active) != legacy
        {
            return Err("HOME station BSS record changed bytes");
        }
        let mut dev = [0u8; 16];
        crate::mt7921::cmd::encode_uni_dev_info_update(0, 0, active, own, &mut dev)
            .ok_or("legacy DEV_INFO")?;
        if scan::station_device_record_on(Vif::HOME, own, active) != Ok(dev) {
            return Err("HOME station DEV_INFO changed bytes");
        }
    }
    // A non-home station vif: the same mt76_connac_mcu_uni_add_dev identity
    // as the independent vif geometry, with the infrastructure STA type.
    for index in 1..4 {
        let vif = Vif::new(index).map_err(|_| "vif")?;
        let (dev, mut bss) = vif
            .device_payloads(own, true, true)
            .map_err(|_| "geometry")?;
        bss[12..16].copy_from_slice(&0x10001u32.to_le_bytes());
        if scan::station_bss_record_on(vif, true) != bss
            || scan::station_device_record_on(vif, own, true) != Ok(dev)
        {
            return Err("station vif BSS/DEV_INFO differ from mt76_connac_mcu_uni_add_dev");
        }
    }
    Ok(())
}
fn mt76_p2p_station_vif_records_match_connac2() -> TestResult {
    station_vif_records().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_station_vif_records_match_connac2
);

fn group_owner() -> Result<(), &'static str> {
    use crate::mt7921::vif_slots::{Link, Vif, Wtbl};
    // mt76_wcid_alloc: lowest free peer WCID; home WCID 1 permanently owned.
    let mut wtbl = Wtbl::default();
    if wtbl.alloc(0) != Ok(2) || wtbl.alloc(1 << 3) != Ok(4) || wtbl.free(1) || !wtbl.free(2) {
        return Err("shared WTBL allocation differs from mt76_wcid_alloc");
    }
    let (mut session, bss) = super::super::super::ht20_tests::prepared(6, false);
    let vif = Vif::new(1).map_err(|_| "vif")?;
    // mt792x_config_mac_addr_list: the second vif's locally administered address.
    let own = crate::mt7921::vif_slots::mac_candidates([2, 0x11, 0x22, 0x33, 0x44, 0x55])[1];
    if session.open_group_link(Vif::HOME, own).is_ok()
        || session.open_group_link(vif, [1; 6]).is_ok()
    {
        return Err("group link opened on the home vif");
    }
    let link = session
        .open_group_link(vif, own)
        .map_err(|_| "group link")?;
    if link != Link::new(vif, 2).map_err(|_| "link")?
        || session.group_link() != Some(link)
        || session.station.link != Link::HOME
        || session.open_group_link(Vif::new(2).map_err(|_| "vif 2")?, own) != Err(Error::Busy)
    {
        return Err("group link identity / single-group admission");
    }
    // An associated group owner cannot be closed or carried into suspend.
    session.group.as_mut().unwrap().station.bss = Some(bss.clone());
    if !session.group_published()
        || session.close_group_link(link) != Err(Error::Busy)
        || run(Box::pin(session.suspend())) != Err(Error::Busy)
    {
        return Err("associated group owner was retired in place");
    }
    session.group.as_mut().unwrap().station.bss = None;
    session
        .close_group_link(link)
        .map_err(|_| "idle group close")?;
    if session.group_link().is_some()
        || session.open_group_link(vif, own).map_err(|_| "reopen")? != link
    {
        return Err("group WCID not returned to the shared map");
    }
    session.retire_group_link();
    if session.wtbl != Wtbl::default() {
        return Err("retired group link kept its WCID");
    }
    Ok(())
}
fn mt76_p2p_group_link_owner_allocates_shared_wcid() -> TestResult {
    group_owner().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_group_link_owner_allocates_shared_wcid
);

fn group_association() -> Result<(), &'static str> {
    use crate::mt7921::vif_slots::{Link, Vif, Wtbl};
    let (mut session, bss) = super::super::super::ht20_tests::prepared(6, true);
    let home = session.state;
    let vif = Vif::new(1).map_err(|_| "vif")?;
    // The fixture AP answers the retained station address; the group vif
    // reuses it here so the shared AP's MLME/RSNA exchange can complete.
    let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
    // mt7921_add_interface -> uni_add_dev(enable): DEV_INFO then BSS on OMAC 1.
    let before = session.backend.frames.len();
    let link = run(Box::pin(session.start_group_link(vif, own))).map_err(|_| "group start")?;
    let (dev, mut vif_bss) = vif
        .device_payloads(own, true, true)
        .map_err(|_| "geometry")?;
    vif_bss[12..16].copy_from_slice(&INFRA_STA);
    let started: Vec<_> = session.backend.frames[before..]
        .iter()
        .filter_map(|(_, frame)| uni(frame, 1).or_else(|| uni(frame, 2)))
        .map(<[u8]>::to_vec)
        .collect();
    if link != Link::new(vif, 2).map_err(|_| "link")?
        || started != [dev.to_vec(), vif_bss.to_vec()]
        || !matches!(session.group_state(), Some(State::ScanReady(_)))
        || session.close_group_link(link) != Err(Error::Busy)
    {
        return Err("group vif DEV_INFO/BSS differ from mt76_connac_mcu_uni_add_dev");
    }
    // Association, WPA2 keys and peer records all on the group link.
    let joined = session.backend.frames.len();
    let tx = session.backend.tx_vifs.len();
    run(Box::pin(session.associate_group(
        link,
        &bss,
        b"narf",
        crate::mt7921::association::Security::Wpa2Psk { psk: [0x55; 32] },
        test_permission(),
        &[],
        Network::P2p,
    )))
    .map_err(|_| "group association")?;
    if session.state != home
        || session.station.link != Link::HOME
        || session.station.bss.is_some()
        || !matches!(session.group_state(), Some(State::Associated { .. }))
    {
        return Err("group association changed the home owner");
    }
    let frames = &session.backend.frames[joined..];
    let bss_records: Vec<_> = frames.iter().filter_map(|(_, f)| uni(f, 2)).collect();
    let sta_records: Vec<_> = frames.iter().filter_map(|(_, f)| uni(f, 3)).collect();
    if bss_records.is_empty()
        || bss_records.iter().any(|body| body[0] != 1)
        || basic_bss(frames).iter().any(|body| body[12..16] != P2P_GC)
        || sta_records.is_empty()
        || sta_records.iter().any(|body| body[0] != 1)
        || !sta_records.iter().any(|body| body[1] == 2)
        || sta_records.iter().any(|body| body[1] == 1)
    {
        return Err("group join records did not use bss_idx 1 / peer WCID 2");
    }
    if session.backend.tx_vifs[tx..].is_empty()
        || session.backend.tx_vifs[tx..].iter().any(|&v| v != 1)
    {
        return Err("group management/EAPOL TX left the group vif");
    }
    // RX demux: the group peer's WCID belongs to the group owner.
    let group_rx = rx_copy(&bss, own, 2);
    let home_rx = rx_copy(&bss, own, 1);
    let owns = |session: &NativeSession, packet: &[u8]| {
        super::super::super::super::scan::rx_native_with_amsdu(packet)
            .is_some_and(|native| session.other_owns_rx(&native))
    };
    if !owns(&session, &group_rx) || owns(&session, &home_rx) {
        return Err("RX WCID demux owner");
    }
    // One shared channel context: a different grant is refused.
    let mut other = test_permission();
    other.power_dbm -= 1;
    if !session.shares_channel_context(test_permission()) || session.shares_channel_context(other) {
        return Err("concurrent join accepted a second channel context");
    }
    session
        .step_group_network(link, None)
        .map_err(|_| "group data step")?;
    if run(Box::pin(session.suspend())) != Err(Error::Busy) {
        return Err("suspend retired an associated group link in place");
    }
    let left = session.backend.frames.len();
    run(Box::pin(session.disassociate_group(link))).map_err(|_| "group leave")?;
    if session.state != home
        || !matches!(session.group_state(), Some(State::ScanReady(_)))
        || basic_bss(&session.backend.frames[left..])
            .iter()
            .any(|body| body[0] != 1 || body[12..16] != P2P_GC)
    {
        return Err("group teardown left its own vif");
    }
    // mt792x_remove_interface -> uni_add_dev(disable): BSS then DEV_INFO.
    let stop = session.backend.frames.len();
    run(Box::pin(session.stop_group_link(link))).map_err(|_| "group stop")?;
    let (dev, mut vif_bss) = vif
        .device_payloads(own, false, true)
        .map_err(|_| "geometry")?;
    vif_bss[12..16].copy_from_slice(&INFRA_STA);
    let stopped: Vec<_> = session.backend.frames[stop..]
        .iter()
        .filter_map(|(_, frame)| uni(frame, 2).or_else(|| uni(frame, 1)))
        .map(<[u8]>::to_vec)
        .collect();
    if stopped != [vif_bss.to_vec(), dev.to_vec()]
        || session.group_link().is_some()
        || session.wtbl != Wtbl::default()
    {
        return Err("group vif removal differs from mt792x_remove_interface");
    }
    Ok(())
}
/// A native RX copy on channel 6 from `bss` to `own` under RXD `wcid`
/// (`MT_RXD1_NORMAL_WLAN_IDX`).
fn rx_copy(bss: &crate::mt7921::firmware_transport::ScanBss, own: [u8; 6], wcid: u16) -> Vec<u8> {
    let mut frame = vec![0u8; 32];
    frame[0] = 0x08;
    frame[1] = 0x02;
    frame[4..10].copy_from_slice(&own);
    frame[10..16].copy_from_slice(&bss.bssid);
    frame[16..22].copy_from_slice(&bss.bssid);
    frame[24..32].copy_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0, 0x08, 0x00]);
    super::super::receive::packet(&frame, wcid, false)
}

fn group_routing() -> Result<(), &'static str> {
    use crate::mt7921::packet_tx::Completion;
    use crate::mt7921::vif_slots::{Link, Vif};
    let (mut session, bss) = super::super::super::ht20_tests::prepared(6, true);
    let vif = Vif::new(1).map_err(|_| "vif")?;
    let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
    let link = run(Box::pin(session.start_group_link(vif, own))).map_err(|_| "group start")?;
    run(Box::pin(session.associate_group(
        link,
        &bss,
        b"narf",
        crate::mt7921::association::Security::Wpa2Psk { psk: [0x55; 32] },
        test_permission(),
        &[],
        Network::P2p,
    )))
    .map_err(|_| "group association")?;
    // 0. A home station wait drains the shared ring: the group peer's
    // WCID copy and a WTBL-miss copy from the group BSS go to the group
    // owner's demux queue; the wait sees only the home copy.
    let home_frame = rx_copy(&bss, own, 1);
    session.backend.packets.clear();
    session.backend.captured_packets.clear();
    session.backend.packets.push_back(rx_copy(&bss, own, 2));
    session.backend.packets.push_back(rx_copy(&bss, own, 0x3ff));
    session.backend.packets.push_back(home_frame.clone());
    let seen =
        run(Box::pin(session.wait_station_rx(100, |_, packet| {
            Ok(Some(packet.to_vec()))
        })))
        .map_err(|_| "home wait")?;
    let group = session.group.as_ref().ok_or("group owner")?;
    if seen != home_frame || group.station.demuxed.len() != 2 {
        return Err("a station wait consumed or dropped the other owner's RX");
    }
    // A home fence moves only the home floor: the group's queued copies
    // stay admissible to it, the shared capture stays open for it, and the
    // home owner is marked fenced (it renews before admitting anything).
    let queued = group.station.demuxed.front().ok_or("queued")?.epoch;
    let group_floor = group.station.epoch;
    session.renew_receive_epoch().map_err(|_| "renew")?;
    let group = session.group.as_ref().ok_or("group owner")?;
    if group.station.epoch != group_floor
        || !session.epoch_admits(&group.station, queued)
        || session.epoch_admits(&session.station, queued)
        || !session.backend.receive_open
        || !session.station.fenced
    {
        return Err("a home fence invalidated or closed the group owner's RX");
    }
    // 1. TX completions are attributed by owner: the group's entry ahead
    // of the home entry is credited to the group, never consumed by home.
    session.data_pending.clear();
    session.data_pending.push_owned(1, link);
    session.data_pending.push_owned(2, Link::HOME);
    if session.data_pending.oldest_for(Link::HOME) != Some(2)
        || session.data_pending.owned_by(link) != 1
    {
        return Err("per-owner pending accounting");
    }
    let done = |token| Completion { token, status: 0 };
    if session.retire_data(done(1)).is_some()
        || session.group.as_ref().map(|g| g.station.tx_credit.len()) != Some(1)
        || session.retire_data(done(2)).map(|c| c.token) != Some(2)
        || !session.data_pending.is_empty()
    {
        return Err("a home wait consumed the group owner's TX completion");
    }
    // An owner with credited completions or entries is not idle.
    if session.close_group_link(link) != Err(Error::Busy) {
        return Err("group closed with credited TX");
    }
    Ok(())
}
fn mt76_p2p_group_owner_routes_rx_and_tx_completions() -> TestResult {
    group_routing().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_group_owner_routes_rx_and_tx_completions
);

fn group_service() -> Result<(), &'static str> {
    use crate::mt7921::vif_slots::{Link, Vif};
    let (mut session, bss) = super::super::super::ht20_tests::prepared(6, true);
    let home = session.state;
    let vif = Vif::new(1).map_err(|_| "vif")?;
    let own = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
    let link = run(Box::pin(session.start_group_link(vif, own))).map_err(|_| "group start")?;
    if session.group_keys_pending(link) || session.group_receive_current(link, 1) != Ok(false) {
        return Err("an unassociated group owner reported key/RX work");
    }
    run(Box::pin(session.associate_group(
        link,
        &bss,
        b"narf",
        crate::mt7921::association::Security::Wpa2Psk { psk: [0x55; 32] },
        test_permission(),
        &[],
        Network::P2p,
    )))
    .map_err(|_| "group association")?;
    // Key/control service runs on the group owner and leaves home intact.
    run(Box::pin(session.service_group_keys(link))).map_err(|_| "group key service")?;
    if session.group_keys_pending(link)
        || session.state != home
        || session.station.link != Link::HOME
        || session.group_receive_current(link, session.receive_epoch) != Ok(true)
        || session.group_receive_current(Link::HOME, session.receive_epoch) != Ok(false)
    {
        return Err("group key service changed the home owner or group RX");
    }
    // Originator BA on the group peer (mt7921_ampdu_action per mt792x_sta):
    // ADDBA leaves on the group vif; the home originator stays idle.
    session.backend.tx_ba_offer = Some((64, 0));
    let tx = session.backend.tx_vifs.len();
    let commands = session.backend.frames.len();
    if run(Box::pin(session.negotiate_group_transmit_ba(link))) != Ok(true)
        || !session
            .group
            .as_ref()
            .is_some_and(|group| group.station.tx_ba.active())
        || session.station.tx_ba.active()
        || session.backend.tx_vifs[tx..].iter().any(|&v| v != 1)
    {
        return Err("group originator BA left its owner or vif");
    }
    // alloc_sta_req and its nested alloc_wtbl_req name the same WCID2.
    let wtbl = [
        1, 2, 1, 0, 1, 1, 0, 0, 13, 0, 40, 0, 2, 2, 1, 0, 0, 0, 0, 0, 8, 0, 28, 0, 0, 1, 0, 0, 0,
        0, 1, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let station = [1, 2, 1, 0, 1, 1, 0, 0, 6, 0, 12, 0, 0, 1, 0, 1, 0, 0, 64, 0];
    let frames = &session.backend.frames[commands..];
    if frames.len() != 3
        || frames[0].1.get(24..) != Some(&[3, 0, 1, 3, 16, 0, 0, 0, 0][..])
        || frames[1].1.get(48..) != Some(&wtbl[..])
        || frames[2].1.get(48..) != Some(&station[..])
    {
        return Err("group ADDBA/WTBL/STA records lost literal peer/owner/order");
    }
    if run(Box::pin(
        session.negotiate_group_transmit_ba_tid(Link::HOME, 1),
    )) != Err(Error::Bounds)
    {
        return Err("a home link was accepted as the group owner");
    }
    Ok(())
}
fn mt76_p2p_group_link_services_keys_and_ba() -> TestResult {
    group_service().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_group_link_services_keys_and_ba
);

fn mt76_p2p_group_link_drives_association_on_group_vif() -> TestResult {
    group_association().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_group_link_drives_association_on_group_vif
);

/// A P2P GO on a non-home AP vif beside a live home station (Linux
/// `mt7921_add_interface` + `mt7921_start_ap` on a second vif of the shared
/// chanctx): START publishes DEV_INFO/BSS (CONNECTION_P2P_GO), BMC and
/// beacon on vif 1 without re-tuning the radio or resetting it; the home
/// association is untouched; RX/TX completions are attributed per owner;
/// STOP retires the GO vif in place (BSS then DEV_INFO disable).
fn go_beside_station() -> Result<(), &'static str> {
    use crate::mt7921::packet_tx::Completion;
    use crate::mt7921::vif_slots::{Link, Vif};
    let (mut session, bss) = super::super::super::ht20_tests::prepared(6, true);
    // Keep the home association and GO on one explicit local20MHz policy.
    // The physical registration retains its firmware MAC; a separate
    // registered GO request target owns the distinct per-vif address.
    let policy = Arc::new(CurrentPolicy {
        database: narf_wireless::reg::db::Database::new(),
        hold_bss_ack: AtomicBool::new(false),
    });
    policy
        .database
        .install(narf_wireless::reg::RegulatoryDomain {
            country_code: *b"US",
            rules: vec![narf_wireless::reg::RegRule {
                freq_start_mhz: 2402,
                freq_end_mhz: 2472,
                max_bandwidth_mhz: 20,
                max_power_dbm: 17,
                flags: narf_wireless::reg::RegFlags::empty(),
                dfs_cac_ms: 0,
            }],
        });
    session.backend.tx_policy = Some(policy);
    run(Box::pin(session.associate_station(
        &bss,
        b"narf",
        crate::mt7921::association::Security::Wpa2Psk { psk: [0x55; 32] },
        test_permission(),
        &[],
    )))
    .map_err(|_| "home station actual secure association on channel6")?;
    let home = session.state;
    let State::Associated {
        info, channel: 6, ..
    } = home
    else {
        return Err("home station fixture is not associated on channel 6");
    };
    let home_mac = info.capabilities.mac;
    let own = crate::mt7921::vif_slots::mac_candidates(home_mac)
        .into_iter()
        .find(|candidate| *candidate != home_mac)
        .ok_or("distinct GO source address")?;
    let binding = crate::iface::ap_tests::bind(info)?;
    binding
        .iface
        .set_iftype(2)
        .map_err(|_| "physical parent station mode")?;
    // This tests the native per-vif owner under actual registry/admin/source
    // checks. The concrete NEW_INTERFACE constructor separately requires the
    // retained BOOT_OWNER, which this local hardware-model Session is not.
    let go_request = super::super::fixture_for(own, 9, true)?;
    let authority = Arc::new(
        ApControlAuthority::bind(
            go_request.admin.clone(),
            &go_request.iface,
            0,
            go_request.ifindex,
            go_request.source.clone(),
        )
        .and_then(ApControlAuthority::reserve)
        .map_err(|_| "distinct registered GO request authority")?,
    );
    if binding.iface.mac() != home_mac
        || binding.iface.current_iftype() != 2
        || own == home_mac
        || authority.identity().map_err(|_| "GO identity")?.mac() != own
    {
        return Err("GO request replaced the physical radio identity");
    }
    let home_floor = session.station.epoch;
    let vif = Vif::new(1).map_err(|_| "vif")?;
    session.open_go(vif, own).map_err(|_| "GO reservation")?;
    if session.open_go(vif, own) != Err(Error::Busy)
        || session.open_group_link(Vif::new(2).map_err(|_| "vif 2")?, [2, 9, 9, 9, 9, 9])
            != Err(Error::Busy)
        || !matches!(session.go_state(), Some((v, State::RadioReady(_))) if v == vif)
    {
        return Err("a second GO or a client link opened beside the GO");
    }
    let before = session.backend.frames.len();
    let epoch = run(Box::pin(session.start_go(
        authority.clone(),
        config(own),
        narf_wireless::ApStartSettings::default(),
    )))
    .map_err(|error| match error {
        Error::Busy => "GO START beside the home station: Busy",
        Error::Authority => "GO START beside the home station: Authority",
        Error::Bounds => "GO START beside the home station: Bounds",
        Error::Timeout => "GO START beside the home station: Timeout",
        Error::MalformedEvent => "GO START beside the home station: MalformedEvent",
        _ => "GO START beside the home station: other native error",
    })?;
    let frames = &session.backend.frames[before..];
    let started = basic_bss(frames);
    if session.state != home
        || session.station.link != Link::HOME
        || session.ap_owner.is_some()
        || !matches!(session.go_state(), Some((_, State::AccessPoint { .. })))
        || started.is_empty()
        || started
            .iter()
            .any(|body| body[0] != vif.index() || body[12..16] != P2P_GO)
    {
        return Err("GO START left its own vif or disturbed the home role");
    }
    // The shared chanctx is the home owner's: no channel switch.
    if frames
        .iter()
        .any(|(_, frame)| ext_id(frame) == Some(crate::mt7921::regs::MCU_EXT_CMD_CHANNEL_SWITCH))
    {
        return Err("GO START re-tuned the home station's channel");
    }
    if session.go_receive_current(epoch) != Ok(true)
        || session.receive_current(session.receive_epoch) != Ok(true)
        || session.backend.receive_epoch != epoch
        || !session.backend.receive_open
        || session.station.epoch != home_floor
        || binding.iface.mac() != home_mac
        || binding.iface.current_iftype() != 2
    {
        return Err("GO and home station are not both receive-current");
    }
    // A GO fence moves only its own floor. The capture must first observe
    // each new nonzero stamp before it reopens for the still-current home
    // station; reopening the GO then fences out every copy from its gap.
    {
        let mut role = session.enter_go().map_err(|_| "GO fence role")?;
        role.renew_receive_epoch().map_err(|_| "GO receive fence")?;
        if role.backend.receive_epoch != role.receive_epoch
            || !role.backend.receive_open
            || role.station.epoch != home_floor
            || role.ap_owner.as_ref().is_none_or(|owner| !owner.fenced)
        {
            return Err("GO fence did not retain the current home capture stamp");
        }
        role.open_ap_capture().map_err(|_| "GO capture reopen")?;
        if role.backend.receive_epoch != role.receive_epoch
            || !role.backend.receive_open
            || role.ap_owner.as_ref().is_none_or(|owner| owner.fenced)
        {
            return Err("GO reopened an unobserved stamp or kept its fence");
        }
    }
    if session.go_receive_current(epoch) != Ok(false)
        || session.go_receive_current(session.receive_epoch) != Ok(true)
        || session.receive_current(epoch) != Ok(true)
        || session.station.epoch != home_floor
    {
        return Err("GO fence admitted an old GO copy or retired the home owner");
    }
    // RX demux in the home role: a copy to the GO address is the GO's,
    // the home peer's WCID stays home.
    let go_rx = rx_copy(&bss, own, 0x3ff);
    let home_rx = rx_copy(
        &bss,
        session.station.bss.as_ref().ok_or("home BSS")?.bssid,
        1,
    );
    let owns = |session: &NativeSession, packet: &[u8]| {
        super::super::super::super::scan::rx_native_with_amsdu(packet)
            .is_some_and(|native| session.go_owns_rx(&native))
    };
    if !owns(&session, &go_rx) || owns(&session, &home_rx) {
        return Err("GO RX demux owner");
    }
    // Same channel only: a home grant on another channel is refused.
    if !session.shares_channel_context(test_permission())
        || session.shares_channel_context(test_permission_for(11))
    {
        return Err("home join accepted a channel other than the GO's");
    }
    // A home wait credits the GO's completion to the GO.
    session.data_pending.clear();
    session.data_pending.push_go(1);
    session.data_pending.push_owned(2, Link::HOME);
    let done = |token| Completion { token, status: 0 };
    if session.data_pending.oldest_for(Link::HOME) != Some(2)
        || session.retire_data(done(1)).is_some()
        || session.retire_data(done(2)).map(|c| c.token) != Some(2)
    {
        return Err("a home wait consumed the GO's TX completion");
    }
    session
        .step_go_network(None)
        .map_err(|_| "GO data step with a credited completion")?;
    if session.close_go() != Err(Error::Busy)
        || run(Box::pin(session.suspend())) != Err(Error::Busy)
    {
        return Err("a started GO closed or suspended in place");
    }
    let stop = session.backend.frames.len();
    run(Box::pin(session.stop_go())).map_err(|_| "GO STOP")?;
    let stopped = &session.backend.frames[stop..];
    let bss_off = basic_bss(stopped);
    let dev_off: Vec<_> = stopped
        .iter()
        .filter_map(|(_, frame)| uni(frame, 1))
        .collect();
    if session.state != home
        || !matches!(session.go_state(), Some((_, State::RadioReady(_))))
        || bss_off
            .iter()
            .any(|body| body[0] != vif.index() || body[12..16] != P2P_GO)
        || bss_off.is_empty()
        || dev_off.is_empty()
    {
        return Err("GO STOP differs from mt7921_stop_ap + mt792x_remove_interface");
    }
    session.close_go().map_err(|_| "idle GO close")?;
    if binding.iface.mac() != home_mac || binding.iface.current_iftype() != 2 {
        return Err("GO STOP changed the physical radio identity or role");
    }
    Ok(())
}
/// The extended MCU command id of a native command frame, if any.
fn ext_id(frame: &[u8]) -> Option<u8> {
    // `station::Command::encode`: cid 0xed marks an extended command and
    // byte 41 carries its ext_cid.
    (frame.get(36) == Some(&0xed))
        .then(|| frame.get(41).copied())
        .flatten()
}
fn mt76_p2p_go_beside_station_owns_vif_rx_tx() -> TestResult {
    go_beside_station().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/p2p",
    mt76_p2p_go_beside_station_owns_vif_rx_tx
);
