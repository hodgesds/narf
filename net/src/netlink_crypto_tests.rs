// SPDX-License-Identifier: GPL-2.0-or-later AND (GPL-2.0-only WITH Linux-syscall-note)
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2011 secunet Security Networks AG
// Copyright (C) 2011 Steffen Klassert <steffen.klassert@secunet.com>
// Linux sources for portions of this file:
// - include/uapi/linux/cryptouser.h (GPL-2.0 WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/cryptouser.h
//   Original authors: secunet Security Networks AG, Steffen Klassert
//   (the struct crypto_report_* field offsets the tests check)
// Related Linux source (v7.3-rc4): crypto/crypto_user.c.
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `NETLINK_CRYPTO` request handling against the live registry.

use super::*;
use narf_crypto::api::{self as capi, generic};
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

const ADMIN: RequestContext = RequestContext {
    admin: true,
    cap_ack: false,
};
const USER: RequestContext = RequestContext {
    admin: false,
    cap_ack: false,
};

fn kind_of(msg: &[u8]) -> u16 {
    u16::from_ne_bytes([msg[4], msg[5]])
}

fn flags_of(msg: &[u8]) -> u16 {
    u16::from_ne_bytes([msg[6], msg[7]])
}

/// The errno of an `NLMSG_ERROR` reply (positive), or `None`.
fn errno_of(msg: &[u8]) -> Option<i32> {
    (kind_of(msg) == NLMSG_ERROR).then(|| -i32::from_ne_bytes([msg[16], msg[17], msg[18], msg[19]]))
}

/// The one reply a request produced, as an errno (0: acknowledged).
fn status(replies: &[Vec<u8>]) -> Option<i32> {
    match replies {
        [only] => errno_of(only),
        _ => None,
    }
}

fn first_registered(name: &str) -> Option<cuser::UserAlgRecord> {
    cuser::registered()
        .into_iter()
        .find(|r| r.info.name == name)
}

fn getalg_by_driver_reports_a_hash() -> TestResult {
    let req = request(CRYPTO_MSG_GETALG, 0, 11, "", "sha256-generic", None);
    let replies = build_replies(&req, USER);
    kt_assert_eq!(replies.len(), 1);
    kt_assert_eq!(kind_of(&replies[0]), CRYPTO_MSG_GETALG);
    kt_assert_eq!(flags_of(&replies[0]), 0);
    kt_assert_eq!(
        u32::from_ne_bytes(replies[0][8..12].try_into().unwrap()),
        11
    );
    let Some(rep) = parse_report(&replies[0]) else {
        return TestResult::Fail("GETALG reply does not parse");
    };
    kt_assert_eq!(rep.name.as_str(), "sha256");
    kt_assert_eq!(rep.driver.as_str(), "sha256-generic");
    kt_assert_eq!(rep.module.as_str(), "kernel");
    kt_assert_eq!(rep.flags & CRYPTO_ALG_TYPE_MASK, CRYPTO_ALG_TYPE_AHASH);
    kt_assert!(rep.flags & CRYPTO_ALG_TESTED != 0);
    kt_assert!(rep.flags & CRYPTO_ALG_INSTANCE == 0);
    // Registration + match references at least.
    kt_assert!(rep.refcnt >= 2);
    let Some(rec) = cuser::registered()
        .into_iter()
        .find(|r| r.info.driver == "sha256-generic")
    else {
        return TestResult::Fail("sha256-generic not registered");
    };
    kt_assert_eq!(rep.priority, Some(rec.info.priority));
    let Some((attr, data)) = rep.report else {
        return TestResult::Fail("no report attribute");
    };
    kt_assert_eq!(attr, CRYPTOCFGA_REPORT_HASH);
    kt_assert_eq!(data.len(), CRYPTO_MAX_NAME + 8);
    kt_assert_eq!(&data[..6], b"ahash\0");
    kt_assert_eq!(u32::from_ne_bytes(data[64..68].try_into().unwrap()), 64);
    kt_assert_eq!(u32::from_ne_bytes(data[68..72].try_into().unwrap()), 32);
    TestResult::Pass
}
kernel_test_in!("net/netlink_crypto", getalg_by_driver_reports_a_hash);

fn getalg_reports_skcipher_and_aead_shapes() -> TestResult {
    let replies = build_replies(
        &request(CRYPTO_MSG_GETALG, 0, 1, "", "cbc-aes-generic", None),
        USER,
    );
    let Some(rep) = replies.first().and_then(|m| parse_report(m)) else {
        return TestResult::Fail("cbc-aes-generic report missing");
    };
    kt_assert_eq!(rep.flags & CRYPTO_ALG_TYPE_MASK, CRYPTO_ALG_TYPE_SKCIPHER);
    let Some((attr, data)) = rep.report else {
        return TestResult::Fail("no skcipher report");
    };
    kt_assert_eq!(attr, CRYPTOCFGA_REPORT_BLKCIPHER);
    kt_assert_eq!(data.len(), 2 * CRYPTO_MAX_NAME + 16);
    kt_assert_eq!(&data[..9], b"skcipher\0");
    kt_assert_eq!(&data[64..71], b"<none>\0");
    let word = |at: usize| u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());
    kt_assert_eq!(word(128), 16); // blocksize
    kt_assert_eq!(word(132), 16); // min_keysize
    kt_assert_eq!(word(136), 32); // max_keysize
    kt_assert_eq!(word(140), 16); // ivsize

    let replies = build_replies(
        &request(CRYPTO_MSG_GETALG, 0, 2, "gcm(aes)", "", None),
        USER,
    );
    let Some(rep) = replies.first().and_then(|m| parse_report(m)) else {
        return TestResult::Fail("gcm(aes) report missing");
    };
    kt_assert_eq!(rep.flags & CRYPTO_ALG_TYPE_MASK, CRYPTO_ALG_TYPE_AEAD);
    let Some((attr, data)) = rep.report else {
        return TestResult::Fail("no aead report");
    };
    kt_assert_eq!(attr, CRYPTOCFGA_REPORT_AEAD);
    kt_assert_eq!(data.len(), 2 * CRYPTO_MAX_NAME + 12);
    kt_assert_eq!(&data[..5], b"aead\0");
    let word = |at: usize| u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());
    kt_assert_eq!(word(128), 1); // blocksize
    kt_assert_eq!(word(132), 16); // maxauthsize
    kt_assert_eq!(word(136), 12); // ivsize
    TestResult::Pass
}
kernel_test_in!(
    "net/netlink_crypto",
    getalg_reports_skcipher_and_aead_shapes
);

fn getalg_by_name_takes_the_first_registered() -> TestResult {
    let Some(first) = first_registered("sha256") else {
        return TestResult::Fail("sha256 not registered");
    };
    let replies = build_replies(&request(CRYPTO_MSG_GETALG, 0, 3, "sha256", "", None), USER);
    let Some(rep) = replies.first().and_then(|m| parse_report(m)) else {
        return TestResult::Fail("GETALG by name gave no report");
    };
    kt_assert_eq!(rep.driver, first.info.driver);
    TestResult::Pass
}
kernel_test_in!(
    "net/netlink_crypto",
    getalg_by_name_takes_the_first_registered
);

fn getalg_errors_echo_the_request() -> TestResult {
    // Unknown name: ENOENT with the whole request echoed.
    let req = request(CRYPTO_MSG_GETALG, 0, 4, "no-such-alg", "", None);
    let replies = build_replies(&req, USER);
    kt_assert_eq!(status(&replies), Some(ENOENT));
    kt_assert_eq!(replies[0].len(), align(NLMSG_HDRLEN + 4 + req.len()));
    kt_assert_eq!(flags_of(&replies[0]), 0);
    kt_assert_eq!(&replies[0][20..20 + req.len()], &req[..]);
    // NETLINK_CAP_ACK: header only, NLM_F_CAPPED.
    let capped = build_replies(
        &req,
        RequestContext {
            admin: false,
            cap_ack: true,
        },
    );
    kt_assert_eq!(status(&capped), Some(ENOENT));
    kt_assert_eq!(capped[0].len(), NLMSG_HDRLEN + 4 + NLMSG_HDRLEN);
    kt_assert_eq!(flags_of(&capped[0]), NLM_F_CAPPED);
    // A payload shorter than crypto_user_alg.
    let mut short = request(CRYPTO_MSG_GETALG, 0, 5, "sha256", "", None);
    short.truncate(NLMSG_HDRLEN + 100);
    let short_len = short.len() as u32;
    short[0..4].copy_from_slice(&short_len.to_ne_bytes());
    kt_assert_eq!(status(&build_replies(&short, USER)), Some(EINVAL));
    // A name with no NUL in its 64 bytes.
    let mut unterminated = request(CRYPTO_MSG_GETALG, 0, 6, "sha256", "", None);
    unterminated[NLMSG_HDRLEN..NLMSG_HDRLEN + CRYPTO_MAX_NAME].fill(b'a');
    kt_assert_eq!(status(&build_replies(&unterminated, USER)), Some(EINVAL));
    // Past CRYPTO_MSG_MAX.
    let beyond = request(CRYPTO_MSG_MAX + 1, 0, 7, "sha256", "", None);
    kt_assert_eq!(status(&build_replies(&beyond, USER)), Some(EINVAL));
    // GETSTAT is gone: ENOTSUPP.
    let stat = request(CRYPTO_MSG_GETSTAT, 0, 8, "sha256", "", None);
    kt_assert_eq!(status(&build_replies(&stat, USER)), Some(ENOTSUPP));
    TestResult::Pass
}
kernel_test_in!("net/netlink_crypto", getalg_errors_echo_the_request);

fn non_requests_and_control_types_are_only_acked() -> TestResult {
    let mut req = request(CRYPTO_MSG_GETALG, NLM_F_ACK, 9, "sha256", "", None);
    // Clear NLM_F_REQUEST.
    let flags = flags_of(&req) & !NLM_F_REQUEST;
    req[6..8].copy_from_slice(&flags.to_ne_bytes());
    let replies = build_replies(&req, USER);
    kt_assert_eq!(status(&replies), Some(0));
    kt_assert_eq!(flags_of(&replies[0]), NLM_F_CAPPED);
    kt_assert_eq!(replies[0].len(), NLMSG_HDRLEN + 4 + NLMSG_HDRLEN);
    // NLMSG_NOOP without NLM_F_ACK: nothing at all.
    let noop = request(1, 0, 10, "", "", None);
    kt_assert!(build_replies(&noop, USER).is_empty());
    TestResult::Pass
}
kernel_test_in!(
    "net/netlink_crypto",
    non_requests_and_control_types_are_only_acked
);

fn dump_lists_every_registration() -> TestResult {
    let expected = cuser::registered();
    let req = request(CRYPTO_MSG_GETALG, NLM_F_DUMP | NLM_F_ACK, 12, "", "", None);
    let replies = build_replies(&req, USER);
    kt_assert_eq!(replies.len(), expected.len() + 1);
    let (done, reports) = replies.split_last().unwrap();
    kt_assert_eq!(kind_of(done), NLMSG_DONE);
    kt_assert_eq!(flags_of(done), NLM_F_MULTI);
    for (msg, rec) in reports.iter().zip(expected.iter()) {
        kt_assert_eq!(flags_of(msg), NLM_F_MULTI);
        let Some(rep) = parse_report(msg) else {
            return TestResult::Fail("dump message does not parse");
        };
        kt_assert_eq!(rep.driver, rec.info.driver);
        kt_assert_eq!(rep.priority, Some(rec.info.priority));
    }
    TestResult::Pass
}
kernel_test_in!("net/netlink_crypto", dump_lists_every_registration);

fn writes_need_cap_net_admin() -> TestResult {
    for kind in [
        CRYPTO_MSG_NEWALG,
        CRYPTO_MSG_DELALG,
        CRYPTO_MSG_UPDATEALG,
        CRYPTO_MSG_DELRNG,
    ] {
        let req = request(kind, 0, 13, "", "sha256-generic", None);
        kt_assert_eq!(status(&build_replies(&req, USER)), Some(EPERM));
    }
    TestResult::Pass
}
kernel_test_in!("net/netlink_crypto", writes_need_cap_net_admin);

fn update_and_delete_argument_errors() -> TestResult {
    // A priority needs a driver name.
    let req = request(CRYPTO_MSG_UPDATEALG, 0, 14, "sha256", "", Some(500));
    kt_assert_eq!(status(&build_replies(&req, ADMIN)), Some(EINVAL));
    // Exact match only: a name alone matches nothing.
    let req = request(CRYPTO_MSG_UPDATEALG, 0, 15, "sha256", "", None);
    kt_assert_eq!(status(&build_replies(&req, ADMIN)), Some(ENOENT));
    // A priority attribute shorter than a u32.
    let mut req = request(CRYPTO_MSG_UPDATEALG, 0, 16, "", "sha256-generic", None);
    req.extend_from_slice(&6u16.to_ne_bytes());
    req.extend_from_slice(&CRYPTOCFGA_PRIORITY_VAL.to_ne_bytes());
    req.extend_from_slice(&[1, 0, 0, 0]);
    let req_len = (req.len() - 2) as u32;
    req[0..4].copy_from_slice(&req_len.to_ne_bytes());
    req.truncate(req.len() - 2);
    kt_assert_eq!(status(&build_replies(&req, ADMIN)), Some(ERANGE));
    // Core algorithms cannot be deleted.
    let req = request(CRYPTO_MSG_DELALG, 0, 17, "", "sha256-generic", None);
    kt_assert_eq!(status(&build_replies(&req, ADMIN)), Some(EINVAL));
    // DELRNG: nothing held, nothing to free.
    let mut delrng = request(CRYPTO_MSG_DELRNG, NLM_F_ACK, 18, "", "", None);
    delrng.truncate(NLMSG_HDRLEN);
    delrng[0..4].copy_from_slice(&(NLMSG_HDRLEN as u32).to_ne_bytes());
    kt_assert_eq!(status(&build_replies(&delrng, ADMIN)), Some(0));
    TestResult::Pass
}
kernel_test_in!("net/netlink_crypto", update_and_delete_argument_errors);

/// Register a second `sha256` driver (the generic implementation under a
/// test name) below the generic priority, run `body`, then remove it.
fn with_spare_sha256(body: impl FnOnce(&str) -> TestResult) -> TestResult {
    const DRIVER: &str = "sha256-nlcrypto-test";
    let Some((mut info, imp)) = generic::algorithms()
        .into_iter()
        .find(|(i, _)| i.name == "sha256")
    else {
        return TestResult::Fail("no generic sha256");
    };
    info.driver = alloc::string::String::from(DRIVER);
    info.priority = 50;
    if capi::register(info, imp).is_err() {
        return TestResult::Fail("spare sha256 did not register");
    }
    let result = body(DRIVER);
    capi::unregister(DRIVER);
    result
}

fn updatealg_priority_changes_selection() -> TestResult {
    with_spare_sha256(|driver| {
        let before = capi::alloc_hash("sha256").map(|t| t.info().driver.clone());
        kt_assert!(before.as_deref() != Ok(driver));
        let req = request(CRYPTO_MSG_UPDATEALG, NLM_F_ACK, 19, "", driver, Some(9000));
        let replies = build_replies(&req, ADMIN);
        kt_assert_eq!(status(&replies), Some(0));
        let after = capi::alloc_hash("sha256").map(|t| t.info().driver.clone());
        kt_assert_eq!(after.as_deref(), Ok(driver));
        // SHA-256("abc") begins ba7816bf (FIPS 180-2, Appendix B.1).
        let digest = capi::alloc_hash("sha256").and_then(|t| t.digest_sync(b"abc"));
        kt_assert_eq!(
            digest.as_deref().ok().map(|d| d[..4].to_vec()),
            Some(alloc::vec![0xba, 0x78, 0x16, 0xbf])
        );
        let replies = build_replies(&request(CRYPTO_MSG_GETALG, 0, 20, "", driver, None), USER);
        let rep = replies.first().and_then(|m| parse_report(m));
        kt_assert_eq!(rep.and_then(|r| r.priority), Some(9000));
        // And back below the generic implementation.
        let req = request(CRYPTO_MSG_UPDATEALG, 0, 21, "", driver, Some(50));
        kt_assert!(build_replies(&req, ADMIN).is_empty());
        let restored = capi::alloc_hash("sha256").map(|t| t.info().driver.clone());
        kt_assert!(restored.as_deref() != Ok(driver));
        TestResult::Pass
    })
}
kernel_test_in!("net/netlink_crypto", updatealg_priority_changes_selection);

fn updatealg_takes_down_spawned_instances() -> TestResult {
    with_spare_sha256(|driver| {
        let hmac_driver = alloc::format!("hmac({driver})");
        // Instantiate hmac over the spare driver explicitly.
        let req = request(CRYPTO_MSG_NEWALG, 0, 22, "", &hmac_driver, None);
        kt_assert_eq!(status(&build_replies(&req, ADMIN)), None);
        let found = cuser::registered()
            .into_iter()
            .find(|r| r.info.driver == hmac_driver);
        let Some(instance) = found else {
            return TestResult::Fail("NEWALG by driver did not instantiate hmac");
        };
        kt_assert_eq!(instance.info.name.as_str(), "hmac(sha256)");
        kt_assert!(cuser::users(driver).unwrap_or(0) >= 1);
        let req = request(CRYPTO_MSG_UPDATEALG, 0, 23, "", driver, None);
        kt_assert!(build_replies(&req, ADMIN).is_empty());
        kt_assert!(cuser::registered()
            .iter()
            .all(|r| r.info.driver != hmac_driver));
        TestResult::Pass
    })
}
kernel_test_in!("net/netlink_crypto", updatealg_takes_down_spawned_instances);

fn delalg_refuses_an_instance_in_use() -> TestResult {
    // An hmac nothing else in the kernel holds.
    let Ok(tfm) = capi::alloc_hash("hmac(sha3-224)") else {
        return TestResult::Skip("hmac(sha3-224) unavailable");
    };
    let driver = tfm.info().driver.clone();
    let req = request(CRYPTO_MSG_GETALG, 0, 24, "", &driver, None);
    let held = build_replies(&req, USER)
        .first()
        .and_then(|m| parse_report(m))
        .map(|r| r.refcnt);
    let del = request(CRYPTO_MSG_DELALG, NLM_F_ACK, 25, "", &driver, None);
    kt_assert_eq!(status(&build_replies(&del, ADMIN)), Some(EBUSY));
    drop(tfm);
    let idle = build_replies(&req, USER)
        .first()
        .and_then(|m| parse_report(m))
        .map(|r| r.refcnt);
    kt_assert_eq!(held.map(|h| h - 1), idle);
    if idle != Some(2) {
        return TestResult::Skip("another holder keeps hmac(sha3-224) in use");
    }
    kt_assert_eq!(status(&build_replies(&del, ADMIN)), Some(0));
    kt_assert_eq!(status(&build_replies(&req, USER)), Some(ENOENT));
    // The template re-forms on the next lookup.
    kt_assert!(capi::alloc_hash("hmac(sha3-224)").is_ok());
    TestResult::Pass
}
kernel_test_in!("net/netlink_crypto", delalg_refuses_an_instance_in_use);

fn newalg_instantiates_once() -> TestResult {
    const NAME: &str = "hmac(sha3-384)";
    // Start from no instance (one may exist from an earlier lookup).
    if let Some(rec) = first_registered(NAME) {
        if cuser::unregister_unused(&rec.info.driver) != Some(true) {
            return TestResult::Skip("hmac(sha3-384) is held elsewhere");
        }
    }
    let req = request(CRYPTO_MSG_NEWALG, NLM_F_ACK, 26, NAME, "", None);
    kt_assert_eq!(status(&build_replies(&req, ADMIN)), Some(0));
    kt_assert!(first_registered(NAME).is_some());
    kt_assert_eq!(status(&build_replies(&req, ADMIN)), Some(EEXIST));
    // A priority needs a driver name.
    let req = request(CRYPTO_MSG_NEWALG, 0, 27, NAME, "", Some(5));
    kt_assert_eq!(status(&build_replies(&req, ADMIN)), Some(EINVAL));
    let req = request(CRYPTO_MSG_NEWALG, 0, 28, "no-such-template(x)", "", None);
    kt_assert_eq!(status(&build_replies(&req, ADMIN)), Some(ENOENT));
    if let Some(rec) = first_registered(NAME) {
        let _ = cuser::unregister_unused(&rec.info.driver);
    }
    TestResult::Pass
}
kernel_test_in!("net/netlink_crypto", newalg_instantiates_once);

fn record(kind: Kind, driver: &str) -> UserAlgRecord {
    UserAlgRecord {
        info: narf_crypto::api::AlgInfo {
            name: alloc::string::String::from("x"),
            driver: alloc::string::String::from(driver),
            priority: 300,
            kind,
            block_size: 16,
            out_size: 16,
            iv_size: 12,
            key_sizes: alloc::vec![16, 32],
            offload: false,
        },
        state: TestState::Passed,
        users: 0,
    }
}

/// Each report attribute has its `struct crypto_report_*` size.
fn report_attributes_have_uapi_sizes() -> TestResult {
    for (kind, attr, len) in [
        (Kind::Hash, CRYPTOCFGA_REPORT_HASH, 72),
        (Kind::Skcipher, CRYPTOCFGA_REPORT_BLKCIPHER, 144),
        (Kind::Aead, CRYPTOCFGA_REPORT_AEAD, 140),
        (Kind::Rng, CRYPTOCFGA_REPORT_RNG, 68),
        (Kind::Akcipher, CRYPTOCFGA_REPORT_AKCIPHER, 64),
        (Kind::Kpp, CRYPTOCFGA_REPORT_KPP, 64),
        (Kind::Sig, CRYPTOCFGA_REPORT_SIG, 64),
    ] {
        let msg = frame(
            CRYPTO_MSG_GETALG,
            0,
            1,
            &report_payload(&record(kind, "x-drv"), 2),
        );
        let Some(rep) = parse_report(&msg) else {
            return TestResult::Fail("synthetic report does not parse");
        };
        kt_assert_eq!(rep.priority, Some(300));
        kt_assert_eq!(rep.refcnt, 2);
        kt_assert_eq!(rep.flags & CRYPTO_ALG_TYPE_MASK, type_bits(kind));
        kt_assert!(rep.flags & CRYPTO_ALG_TESTED != 0);
        let Some((got, data)) = rep.report else {
            return TestResult::Fail("synthetic report has no attribute");
        };
        kt_assert_eq!(got, attr);
        kt_assert_eq!(data.len(), len);
    }
    let kem = frame(
        CRYPTO_MSG_GETALG,
        0,
        1,
        &report_payload(&record(Kind::Kem, "k"), 2),
    );
    kt_assert_eq!(parse_report(&kem).and_then(|r| r.report), None);
    kt_assert!(alg_flags(&record(Kind::Hash, "hmac(x-drv)")) & CRYPTO_ALG_INSTANCE != 0);
    TestResult::Pass
}
kernel_test_in!("net/netlink_crypto", report_attributes_have_uapi_sizes);

fn priority_attribute_parses_like_nlmsg_parse() -> TestResult {
    let mut attrs = Vec::new();
    put_attr(&mut attrs, 99, &[1, 2, 3]);
    put_attr(&mut attrs, CRYPTOCFGA_PRIORITY_VAL, &7u32.to_ne_bytes());
    kt_assert_eq!(priority_attr(&attrs), Ok(Some(7)));
    let mut short = Vec::new();
    put_attr(&mut short, CRYPTOCFGA_PRIORITY_VAL, &[1, 0]);
    kt_assert_eq!(priority_attr(&short), Err(ERANGE));
    kt_assert_eq!(priority_attr(&[]), Ok(None));
    TestResult::Pass
}
kernel_test_in!(
    "net/netlink_crypto",
    priority_attribute_parses_like_nlmsg_parse
);

fn successful_acks_are_capped_headers() -> TestResult {
    let req = request(CRYPTO_MSG_GETALG, 0, 9, "a", "", None);
    let ok = ack(0, &req, false);
    kt_assert_eq!(ok.len(), NLMSG_HDRLEN + 4 + NLMSG_HDRLEN);
    kt_assert_eq!(flags_of(&ok), NLM_F_CAPPED);
    kt_assert_eq!(errno_of(&ok), Some(0));
    kt_assert_eq!(&ok[20..36], &req[..16]);
    TestResult::Pass
}
kernel_test_in!("net/netlink_crypto", successful_acks_are_capped_headers);
