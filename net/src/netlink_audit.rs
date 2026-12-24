// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Minimal Linux `NETLINK_AUDIT` control-plane responder.
//!
//! Audit configuration is authority-bearing state, so the compatibility
//! socket exposes status and empty rule enumeration but never treats a Linux
//! uid as permission to mutate it.

extern crate alloc;

use alloc::vec::Vec;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 2;
const NLM_F_ACK: u16 = 4;

pub const AUDIT_GET: u16 = 1000;
pub const AUDIT_SET: u16 = 1001;
pub const AUDIT_LIST_RULES: u16 = 1013;

// `linux/audit.h`: these messages originate in userspace. With auditing
// disabled Linux accepts them without creating a record; libaudit still
// expects the requested successful netlink ACK.
const AUDIT_USER: u16 = 1005;
const AUDIT_FIRST_USER_MSG: u16 = 1100;
const AUDIT_LAST_USER_MSG: u16 = 1199;
const AUDIT_FIRST_USER_MSG2: u16 = 2100;
const AUDIT_LAST_USER_MSG2: u16 = 2999;

// `audit_netlink_ok` (kernel/audit.c) classes. Obsolete list/add/del are
// -EOPNOTSUPP; configuration writes require CAP_AUDIT_CONTROL, which a
// Linux uid never confers here, so they are -EPERM like AUDIT_SET.
const AUDIT_LIST: u16 = 1002;
const AUDIT_ADD: u16 = 1003;
const AUDIT_DEL: u16 = 1004;
const AUDIT_ADD_RULE: u16 = 1011;
const AUDIT_DEL_RULE: u16 = 1012;
const AUDIT_TRIM: u16 = 1014;
const AUDIT_MAKE_EQUIV: u16 = 1015;
const AUDIT_TTY_SET: u16 = 1017;
const AUDIT_SET_FEATURE: u16 = 1018;
// Recognised read-only control queries NARF does not implement yet.
const AUDIT_SIGNAL_INFO: u16 = 1010;
const AUDIT_TTY_GET: u16 = 1016;
const AUDIT_GET_FEATURE: u16 = 1019;

const EINVAL: i32 = 22;
const EPERM: i32 = 1;
const EOPNOTSUPP: i32 = 95;

fn align(len: usize) -> usize {
    (len + 3) & !3
}

fn frame(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut out = Vec::with_capacity(align(len));
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align(len), 0);
    out
}

fn error(errno: i32, seq: u32, request: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + request.len());
    payload.extend_from_slice(&(-errno).to_ne_bytes());
    payload.extend_from_slice(request);
    frame(NLMSG_ERROR, 0, seq, &payload)
}

fn status(seq: u32) -> Vec<u8> {
    // Linux struct audit_status. NARF has no global audit collector enabled,
    // so all counters and configuration fields truthfully report zero.
    frame(AUDIT_GET, 0, seq, &[0u8; 44])
}

fn build_one(request: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    if request.len() < NLMSG_HDRLEN {
        return Err(());
    }
    let declared = u32::from_ne_bytes(request[0..4].try_into().map_err(|_| ())?) as usize;
    if declared < NLMSG_HDRLEN || declared > request.len() {
        return Err(());
    }
    let request = &request[..declared];
    let kind = u16::from_ne_bytes(request[4..6].try_into().map_err(|_| ())?);
    let flags = u16::from_ne_bytes(request[6..8].try_into().map_err(|_| ())?);
    let seq = u32::from_ne_bytes(request[8..12].try_into().map_err(|_| ())?);
    let mut replies = match kind {
        AUDIT_GET => alloc::vec![status(seq)],
        // `audit_receive_msg` answers AUDIT_LIST_RULES with the rule list
        // and NLMSG_DONE whether or not NLM_F_DUMP is set; `auditctl -l`
        // sends it as a plain REQUEST|ACK.
        AUDIT_LIST_RULES => {
            alloc::vec![frame(NLMSG_DONE, NLM_F_MULTI, seq, &0i32.to_ne_bytes())]
        }
        AUDIT_SET | AUDIT_ADD_RULE | AUDIT_DEL_RULE | AUDIT_TRIM | AUDIT_MAKE_EQUIV
        | AUDIT_TTY_SET | AUDIT_SET_FEATURE => alloc::vec![error(EPERM, seq, request)],
        AUDIT_USER
        | AUDIT_FIRST_USER_MSG..=AUDIT_LAST_USER_MSG
        | AUDIT_FIRST_USER_MSG2..=AUDIT_LAST_USER_MSG2 => Vec::new(),
        AUDIT_LIST | AUDIT_ADD | AUDIT_DEL | AUDIT_SIGNAL_INFO | AUDIT_TTY_GET
        | AUDIT_GET_FEATURE => alloc::vec![error(EOPNOTSUPP, seq, request)],
        // `audit_netlink_ok`: "bad msg" → -EINVAL.
        _ => alloc::vec![error(EINVAL, seq, request)],
    };
    if flags & NLM_F_ACK != 0
        && !replies
            .iter()
            .any(|message| message.get(4..6) == Some(&NLMSG_ERROR.to_ne_bytes()))
    {
        replies.push(error(0, seq, request));
    }
    Ok(replies)
}

/// Handle every aligned audit-netlink message in one datagram.
pub fn build_replies(datagram: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    let mut offset = 0;
    let mut replies = Vec::new();
    while offset < datagram.len() {
        let remaining = &datagram[offset..];
        if remaining.len() < NLMSG_HDRLEN {
            return Err(());
        }
        let len = u32::from_ne_bytes(remaining[0..4].try_into().map_err(|_| ())?) as usize;
        if len < NLMSG_HDRLEN || len > remaining.len() {
            return Err(());
        }
        replies.extend(build_one(&remaining[..len])?);
        let step = align(len);
        if step > remaining.len() {
            if len == remaining.len() {
                break;
            }
            return Err(());
        }
        offset += step;
    }
    Ok(replies)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    const NLM_F_REQUEST: u16 = 1;

    fn request(kind: u16, flags: u16, seq: u32) -> Vec<u8> {
        frame(kind, flags | NLM_F_REQUEST, seq, &[])
    }

    fn get_returns_disabled_status() -> narf_kernel_test::TestResult {
        let replies = build_replies(&request(AUDIT_GET, 0, 7)).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            AUDIT_GET
        );
        narf_kernel_test::kt_assert_eq!(replies[0].len(), align(NLMSG_HDRLEN + 44));
        narf_kernel_test::kt_assert!(replies[0][NLMSG_HDRLEN..].iter().all(|byte| *byte == 0));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_audit", get_returns_disabled_status);

    fn set_requires_native_authority() -> narf_kernel_test::TestResult {
        let replies = build_replies(&request(AUDIT_SET, 0, 8)).unwrap();
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            -EPERM
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_audit", set_requires_native_authority);

    /// `audit_receive` does not ask for `NLM_F_REQUEST`.
    fn a_message_need_not_be_a_request() -> narf_kernel_test::TestResult {
        let replies = build_replies(&frame(AUDIT_GET, 0, 7, &[])).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            AUDIT_GET
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_audit", a_message_need_not_be_a_request);

    fn userspace_records_are_acknowledged_when_audit_is_disabled() -> narf_kernel_test::TestResult {
        let replies = build_replies(&request(AUDIT_FIRST_USER_MSG, NLM_F_ACK, 9)).unwrap();
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            NLMSG_ERROR
        );
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            0
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_audit",
        userspace_records_are_acknowledged_when_audit_is_disabled
    );
}
