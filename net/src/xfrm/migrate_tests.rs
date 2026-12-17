// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): net/xfrm/xfrm_policy.c, net/xfrm/xfrm_state.c, net/xfrm/xfrm_user.c, include/uapi/linux/xfrm.h
// Linux kernel credits: see LICENSES.md.

//! Kernel tests (`net/ipsec`) for `XFRM_MSG_MIGRATE` /
//! `XFRM_MSG_MIGRATE_STATE` and the layouts of their uapi structures.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::migrate::ENODATA;
use super::output::{output_one, resolve_for_test};
use super::selector::{a4, flow4};
use super::state::{EEXIST, EINVAL, ENOENT, ESRCH};
use super::subpolicy_tests::{attrs, captured, esp_sa, ptype, tmpl, tmpls};
use super::tests::{errno, in_ns, msg, policy_info, req, udp4, A, A6, B, B6, NLM_F_ACK, O1, O2};
use super::uapi::*;

macro_rules! check {
    ($c:expr, $m:literal) => {
        if !$c {
            return Err($m);
        }
    };
}

const O3: [u8; 4] = [198, 51, 100, 3];
const O4: [u8; 4] = [198, 51, 100, 4];
const O5: [u8; 4] = [198, 51, 100, 5];

/// `struct xfrm_user_migrate`, `xfrm_user_kmaddress` and
/// `xfrm_user_migrate_state` at Linux's offsets.
fn smoke_xfrm_migrate_uapi_layout() -> TestResult {
    in_ns(0x41, |_| {
        let mut raw = [0u8; USER_MIGRATE_LEN];
        raw[0..4].copy_from_slice(&O1);
        raw[16..20].copy_from_slice(&O2);
        raw[32..36].copy_from_slice(&O3);
        raw[48..52].copy_from_slice(&O4);
        raw[64] = IPPROTO_ESP;
        raw[65] = XFRM_MODE_TUNNEL;
        raw[68..72].copy_from_slice(&7u32.to_ne_bytes());
        raw[72..74].copy_from_slice(&AF_INET.to_ne_bytes());
        raw[74..76].copy_from_slice(&AF_INET6.to_ne_bytes());
        let m = UserMigrate::parse(&raw);
        check!(
            m.old_daddr == a4(O1)
                && m.old_saddr == a4(O2)
                && m.new_daddr == a4(O3)
                && m.new_saddr == a4(O4)
                && m.proto == IPPROTO_ESP
                && m.mode == XFRM_MODE_TUNNEL
                && m.reqid == 7
                && m.old_family == AF_INET
                && m.new_family == AF_INET6,
            "xfrm_user_migrate parse"
        );
        let mut out = [0xffu8; USER_MIGRATE_LEN];
        m.write(&mut out);
        check!(out == raw, "xfrm_user_migrate write (reserved zeroed)");

        let mut raw = [0u8; USER_KMADDRESS_LEN];
        raw[0..16].copy_from_slice(&A6);
        raw[16..32].copy_from_slice(&B6);
        raw[32..36].copy_from_slice(&3u32.to_ne_bytes());
        raw[36..38].copy_from_slice(&AF_INET6.to_ne_bytes());
        let k = UserKmaddress::parse(&raw);
        check!(
            k.local == A6 && k.remote == B6 && k.reserved == 3 && k.family == AF_INET6,
            "xfrm_user_kmaddress parse"
        );
        let mut out = [0xffu8; USER_KMADDRESS_LEN];
        k.write(&mut out);
        check!(
            out == raw,
            "xfrm_user_kmaddress write (tail padding zeroed)"
        );

        let mut raw = [0u8; USER_MIGRATE_STATE_LEN];
        raw[0..4].copy_from_slice(&O2);
        raw[16..20].copy_from_slice(&0x1234u32.to_be_bytes());
        raw[20..22].copy_from_slice(&AF_INET.to_ne_bytes());
        raw[22] = IPPROTO_ESP;
        raw[24..28].copy_from_slice(&O3);
        raw[40..44].copy_from_slice(&O1);
        raw[56..60].copy_from_slice(&5u32.to_ne_bytes());
        raw[60..64].copy_from_slice(&0xfu32.to_ne_bytes());
        raw[64 + 40..64 + 42].copy_from_slice(&AF_INET.to_ne_bytes());
        raw[120..124].copy_from_slice(&9u32.to_ne_bytes());
        raw[124..128].copy_from_slice(&XFRM_MIGRATE_STATE_UPDATE_H2H_SEL.to_ne_bytes());
        raw[128..130].copy_from_slice(&AF_INET.to_ne_bytes());
        let s = UserMigrateState::parse(&raw);
        check!(
            s.id.daddr == a4(O2)
                && s.id.spi == 0x1234
                && s.id.family == AF_INET
                && s.id.proto == IPPROTO_ESP
                && s.new_daddr == a4(O3)
                && s.new_saddr == a4(O1)
                && s.old_mark.v == 5
                && s.old_mark.m == 0xf
                && s.new_sel.family == AF_INET
                && s.new_reqid == 9
                && s.flags == XFRM_MIGRATE_STATE_UPDATE_H2H_SEL
                && s.new_family == AF_INET
                && s.reserved == 0,
            "xfrm_user_migrate_state parse"
        );
        let mut out = [0xffu8; USER_MIGRATE_STATE_LEN];
        s.write(&mut out);
        check!(out == raw, "xfrm_user_migrate_state write");
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_migrate_uapi_layout);

fn migrate_entry(old_dst: [u8; 4], new_dst: [u8; 4]) -> UserMigrate {
    UserMigrate {
        old_daddr: a4(old_dst),
        old_saddr: a4(O1),
        new_daddr: a4(new_dst),
        new_saddr: a4(O1),
        proto: IPPROTO_ESP,
        mode: XFRM_MODE_TUNNEL,
        reqid: 1,
        old_family: AF_INET,
        new_family: AF_INET,
    }
}

fn entries(m: &[UserMigrate]) -> Vec<u8> {
    let mut b = alloc::vec![0u8; USER_MIGRATE_LEN * m.len()];
    for (i, e) in m.iter().enumerate() {
        e.write(&mut b[i * USER_MIGRATE_LEN..]);
    }
    b
}

/// MIGRATE moves a tunnel SA (keys, reqid and sequence numbers kept) and
/// the policy template to a new peer address, deletes the old SA and
/// announces the move to `XFRMNLGRP_MIGRATE` in Linux's layout; refused
/// requests change nothing.
fn smoke_xfrm_migrate() -> TestResult {
    in_ns(0x42, |ns| {
        let n = super::net(ns);
        let x = esp_sa(ns, AF_INET, XFRM_MODE_TUNNEL, 0x5001, &O1, &O2, 1)?;
        let p = policy_info(XFRM_POLICY_OUT, 10, 0);
        let t = tmpls(&[tmpl(AF_INET, IPPROTO_ESP, XFRM_MODE_TUNNEL, &O1, &O2, 1)]);
        check!(
            errno(&req(
                ns,
                &msg(XFRM_MSG_NEWPOLICY, NLM_F_ACK, &p, &[(XFRMA_TMPL, &t)])
            )) == 0,
            "OUT policy"
        );
        let index = n.policies()[0].1.index();
        let first = output_one(&x, udp4(A, B, b"one")).map_err(|_| "ESP output")?;
        check!(rd_be32(&first, 24) == 1, "first packet is sequence 1");

        let sel = UserpolicyInfo::parse(&p).sel;
        let mut id = alloc::vec![0u8; USERPOLICY_ID_LEN];
        UserpolicyId {
            sel,
            index: 0,
            dir: XFRM_POLICY_OUT,
        }
        .write(&mut id);
        let km = UserKmaddress {
            local: a4(O1),
            remote: a4(O3),
            reserved: 0,
            family: AF_INET,
        };
        let mut kb = [0u8; USER_KMADDRESS_LEN];
        km.write(&mut kb);
        let mig = |m: &[UserMigrate], extra: &[(u16, &[u8])]| {
            let e = entries(m);
            let mut a: Vec<(u16, &[u8])> = alloc::vec![(XFRMA_MIGRATE, &e[..])];
            a.extend_from_slice(extra);
            errno(&req(ns, &msg(XFRM_MSG_MIGRATE, NLM_F_ACK, &id, &a)))
        };

        // Refusals first.
        let mut zero = migrate_entry(O2, O3);
        zero.new_daddr = [0; 16];
        check!(mig(&[zero], &[]) == EINVAL, "a zero new address is -EINVAL");
        let e = migrate_entry(O2, O3);
        check!(mig(&[e, e], &[]) == EINVAL, "duplicate entries are -EINVAL");
        check!(mig(&[e; 7], &[]) == EINVAL, "seven entries are -EINVAL");
        check!(
            mig(&[e], &[(XFRMA_POLICY_TYPE, &ptype(XFRM_POLICY_TYPE_SUB))]) == ENOENT,
            "no sub policy: -ENOENT"
        );
        // An SA the policy has no template for: -ENODATA, nothing moved.
        esp_sa(ns, AF_INET, XFRM_MODE_TUNNEL, 0x5002, &O1, &O4, 1)?;
        check!(
            mig(&[migrate_entry(O4, O5)], &[]) == ENODATA,
            "no template matched: -ENODATA"
        );
        check!(
            n.state_lookup(&a4(O4), 0x5002, IPPROTO_ESP, AF_INET, 0)
                .is_some()
                && n.state_lookup(&a4(O5), 0x5002, IPPROTO_ESP, AF_INET, 0)
                    .is_none(),
            "a refused MIGRATE leaves the SAs alone"
        );
        let mut bad_dir = id.clone();
        bad_dir[60] = 3;
        let e2 = entries(&[e]);
        check!(
            errno(&req(
                ns,
                &msg(
                    XFRM_MSG_MIGRATE,
                    NLM_F_ACK,
                    &bad_dir,
                    &[(XFRMA_MIGRATE, &e2)]
                )
            )) == EINVAL,
            "direction 3 is -EINVAL"
        );
        check!(
            captured(ns, XFRMNLGRP_MIGRATE).is_empty(),
            "no MIGRATE event yet"
        );

        // The move.
        check!(mig(&[e], &[(XFRMA_KMADDRESS, &kb)]) == 0, "MIGRATE");
        check!(
            n.state_lookup(&a4(O2), 0x5001, IPPROTO_ESP, AF_INET, 0)
                .is_none()
                && !x.is_valid(),
            "the old SA is gone"
        );
        let xc = n
            .state_lookup(&a4(O3), 0x5001, IPPROTO_ESP, AF_INET, 0)
            .ok_or("the SA at the new address")?;
        check!(
            xc.is_valid() && xc.reqid == 1 && xc.saddr == a4(O1) && xc.mode == XFRM_MODE_TUNNEL,
            "same SPI, reqid, mode and source"
        );
        let second = output_one(&xc, udp4(A, B, b"two")).map_err(|_| "ESP output after")?;
        check!(
            rd_be32(&second, 24) == 2 && second[16..20] == O3,
            "sequence numbers continue towards the new peer"
        );
        let pols = n.policies();
        check!(
            pols.len() == 1
                && pols[0].1.index() == index
                && pols[0].1.tmpls[0].id.daddr == a4(O3)
                && pols[0].1.tmpls[0].saddr == a4(O1),
            "the policy's template points at the new peer"
        );
        let fl = flow4(&udp4(A, B, b"3")).ok_or("flow4")?;
        let xs = resolve_for_test(&n, &fl).map_err(|_| "bundle")?;
        check!(
            xs.len() == 1 && alloc::sync::Arc::ptr_eq(&xs[0], &xc),
            "output resolves to the moved SA"
        );

        // The event: userpolicy_id, KMADDRESS, POLICY_TYPE, MIGRATE.
        let ev = captured(ns, XFRMNLGRP_MIGRATE);
        check!(ev.len() == 1, "one MIGRATE event");
        let m = &ev[0];
        check!(
            rd_u16(m, 4) == XFRM_MSG_MIGRATE && rd_u32(m, 8) == 0 && rd_u32(m, 12) == 0,
            "XFRM_MSG_MIGRATE from the kernel"
        );
        let pid = UserpolicyId::parse(&m[16..]);
        check!(
            pid.sel == sel && pid.dir == XFRM_POLICY_OUT && pid.index == 0,
            "the request's selector and direction"
        );
        let a = attrs(m, USERPOLICY_ID_LEN);
        check!(
            a == [
                (XFRMA_KMADDRESS, kb.to_vec()),
                (XFRMA_POLICY_TYPE, ptype(0).to_vec()),
                (XFRMA_MIGRATE, entries(&[e])),
            ],
            "KMADDRESS, POLICY_TYPE, then each entry"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_migrate);

/// MIGRATE_STATE moves one SA by its triple to a new peer and reqid and
/// reports it; its header and attribute checks refuse what Linux does.
fn smoke_xfrm_migrate_state() -> TestResult {
    in_ns(0x43, |ns| {
        let n = super::net(ns);
        let x = esp_sa(ns, AF_INET, XFRM_MODE_TUNNEL, 0x6001, &O1, &O2, 1)?;
        output_one(&x, udp4(A, B, b"one")).map_err(|_| "ESP output")?;
        let um = UserMigrateState {
            id: UsersaId {
                daddr: a4(O2),
                spi: 0x6001,
                family: AF_INET,
                proto: IPPROTO_ESP,
            },
            new_daddr: a4(O3),
            new_saddr: a4(O1),
            new_sel: x.dynm.lock().sel,
            new_reqid: 5,
            new_family: AF_INET,
            ..Default::default()
        };
        let send = |u: &UserMigrateState, a: &[(u16, &[u8])]| {
            let mut b = [0u8; USER_MIGRATE_STATE_LEN];
            u.write(&mut b);
            errno(&req(ns, &msg(XFRM_MSG_MIGRATE_STATE, NLM_F_ACK, &b, a)))
        };
        check!(
            errno(&req(
                ns,
                &msg(XFRM_MSG_MIGRATE_STATE, NLM_F_ACK, &[0; 128], &[])
            )) == EINVAL,
            "a short header is -EINVAL"
        );
        let mut u = um;
        u.id.spi = 0;
        check!(send(&u, &[]) == EINVAL, "SPI 0 is -EINVAL");
        let mut u = um;
        u.reserved = 1;
        check!(send(&u, &[]) == EINVAL, "reserved is -EINVAL");
        let mut u = um;
        u.flags = 4;
        check!(send(&u, &[]) == EINVAL, "an unknown flag is -EINVAL");
        check!(
            send(&um, &[(XFRMA_IF_ID, &1u32.to_ne_bytes())]) == EINVAL,
            "XFRMA_IF_ID is not taken"
        );
        let mut u = um;
        u.id.spi = 0x6009;
        check!(send(&u, &[]) == ESRCH, "no such SA: -ESRCH");
        let mut u = um;
        u.flags = XFRM_MIGRATE_STATE_UPDATE_H2H_SEL;
        check!(send(&u, &[]) == EINVAL, "H2H needs a host-to-host selector");
        let mut espintcp = [0u8; ENCAP_TMPL_LEN];
        espintcp[0..2].copy_from_slice(&7u16.to_ne_bytes());
        check!(
            send(&um, &[(XFRMA_ENCAP, &espintcp)]) == EINVAL,
            "only ESP-in-UDP encapsulation"
        );
        check!(
            send(&um, &[(XFRMA_MTIMER_THRESH, &5u32.to_ne_bytes())]) == EINVAL,
            "MTIMER_THRESH needs encapsulation"
        );
        esp_sa(ns, AF_INET, XFRM_MODE_TUNNEL, 0x6001, &O1, &O3, 1)?;
        check!(send(&um, &[]) == EEXIST, "the new triple is taken: -EEXIST");
        let taken = n
            .state_lookup(&a4(O3), 0x6001, IPPROTO_ESP, AF_INET, 0)
            .ok_or("taken")?;
        n.state_delete(&taken);
        check!(
            captured(ns, XFRMNLGRP_MIGRATE).is_empty(),
            "nothing moved yet"
        );

        check!(send(&um, &[]) == 0, "MIGRATE_STATE");
        check!(!x.is_valid(), "the old SA is gone");
        let xc = n
            .state_lookup(&a4(O3), 0x6001, IPPROTO_ESP, AF_INET, 0)
            .ok_or("the moved SA")?;
        check!(xc.reqid == 5 && xc.saddr == a4(O1), "new reqid and source");
        let p = output_one(&xc, udp4(A, B, b"two")).map_err(|_| "ESP output after")?;
        check!(rd_be32(&p, 24) == 2, "sequence numbers continue");
        let ev = captured(ns, XFRMNLGRP_MIGRATE);
        check!(
            ev.len() == 1 && rd_u16(&ev[0], 4) == XFRM_MSG_MIGRATE_STATE && rd_u32(&ev[0], 8) == 42,
            "one MIGRATE_STATE event with the request's sequence"
        );
        check!(
            UserMigrateState::parse(&ev[0][16..]) == um,
            "the header echoes the request"
        );
        check!(
            attrs(&ev[0], USER_MIGRATE_STATE_LEN).is_empty(),
            "no attributes"
        );
        Ok(())
    })
}
kernel_test_in!("net/ipsec", smoke_xfrm_migrate_state);
