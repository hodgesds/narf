// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Native single-PF B0 Ethernet steering (Linux mlx4/mcg.c).

use super::{wire, CmdOp, Mlx4Error, Mlx4Eth};

/// Linux encodes the port, steering type and destination in a 16-byte GID.
fn ethernet_gid(mac: [u8; 6]) -> [u8; 16] {
    let mut gid = [0; 16];
    gid[5] = 1; // port 1
    gid[7] = if mac[0] & 1 == 0 { 1 << 1 } else { 0 };
    gid[10..].copy_from_slice(&mac);
    gid
}

/// Prefix of Linux's mlx4_mgm with one Ethernet QP member. The rest of
/// the command mailbox is zero-filled by cmd_in_mailbox.
fn ethernet_mgm(gid: &[u8; 16], qpn: u32, next: u32) -> [u8; 36] {
    let mut entry = [0; 36];
    wire::put_be32(&mut entry, 0, next << 6);
    wire::put_be32(&mut entry, 4, (1 << 30) | 1);
    entry[16..32].copy_from_slice(gid);
    wire::put_be32(&mut entry, 32, qpn);
    entry
}

impl Mlx4Eth {
    fn empty_mgm(&self, index: u32) -> Result<(), Mlx4Error> {
        let header = self.cmd_out_mailbox(CmdOp::ReadMcg, 0, index, 8)?;
        if wire::get_be32(&header, 4) & 0x00ff_ffff != 0 || wire::get_be32(&header, 0) != 0 {
            return Err(Mlx4Error::Other("occupied entry in fresh steering table"));
        }
        Ok(())
    }

    /// After PF reset and INIT_PORT this driver owns a new, zeroed table.
    /// Install the port MAC and broadcast exactly as mlx4_en_start_port
    /// does. With only two exact rules there can be at most one collision.
    pub(super) fn attach_b0_steering(
        &self,
        mac: [u8; 6],
        qpn: u32,
        log_hash_size: u8,
    ) -> Result<(), Mlx4Error> {
        let heads = 1 << log_hash_size;
        let station = ethernet_gid(mac);
        let broadcast = ethernet_gid([0xff; 6]);
        let gid_hash = |gid: &[u8; 16]| {
            let hash = self.cmd_in_mailbox(CmdOp::MgidHash, 1, 0, gid)? as u16;
            let index = u32::from(hash);
            if index >= heads {
                return Err(Mlx4Error::Other("firmware GID hash outside steering table"));
            }
            Ok(index)
        };
        let station_head = gid_hash(&station)?;
        let broadcast_head = gid_hash(&broadcast)?;
        let collision = station_head == broadcast_head;
        let broadcast_slot = if collision { heads } else { broadcast_head };
        self.empty_mgm(station_head)?;
        self.empty_mgm(broadcast_slot)?;
        // Publish the overflow entry before linking it from the hash head.
        self.cmd_in_mailbox(
            CmdOp::WriteMcg,
            0,
            broadcast_slot,
            &ethernet_mgm(&broadcast, qpn, 0),
        )?;
        self.cmd_in_mailbox(
            CmdOp::WriteMcg,
            0,
            station_head,
            &ethernet_mgm(&station, qpn, if collision { broadcast_slot } else { 0 }),
        )?;

        // The netif currently receives all multicast. Linux's ALLMULTI
        // path disables the port MAC filter and installs a default member
        // for multicast misses only. Foreign unicast has no default rule.
        self.cmd(0, 1, 1, CmdOp::SetMcastFltr, 0, false)?;
        self.cmd_in_mailbox(CmdOp::WriteMcg, 1, 1 << 16, &ethernet_mgm(&[0; 16], qpn, 0))?;
        Ok(())
    }
}
