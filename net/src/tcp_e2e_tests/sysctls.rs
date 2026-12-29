// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/tcp_input.c (tcp_check_urg), net/ipv4/tcp_output.c
// (tcp_retrans_try_collapse) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! What single keys of `net.ipv4` change.

use super::*;
use narf_lib::sysctl::tcp::INITIAL;

/// The urgent byte that the server has after the client sent `abc` as urgent data.
fn urgent_byte(standard: i64) -> Result<Result<u8, i32>, &'static str> {
    reset();
    INITIAL.stdurg.set(standard);
    let c = open()?;
    expect(tcp_core::send_oob_errno(c.client, b"abc"), Ok(3), "send")?;
    settle();
    Ok(tcp_core::recv_oob_errno(c.server, false))
}

fn meaning_of_the_urgent_pointer() -> Result<(), &'static str> {
    if urgent_byte(0)? != Ok(b'c') {
        return Err("the urgent byte is not the one before the pointer");
    }
    // The pointer names the byte after `c` then, which was not sent.
    if urgent_byte(1)?.is_ok() {
        return Err("tcp_stdurg does not change what the urgent pointer names");
    }
    Ok(())
}

/// `net.ipv4.tcp_stdurg`: whether the urgent pointer names the last urgent byte or the
/// one after it.
fn smoke_tcp_e2e_stdurg() -> TestResult {
    let result = meaning_of_the_urgent_pointer();
    narf_lib::sysctl::tcp::__reset_for_test();
    finish(result)
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_stdurg);

/// How much is sent again at once of two segments of 100 bytes.
fn sent_again_at_once(collapse: i64) -> Result<u32, &'static str> {
    reset();
    INITIAL.retrans_collapse.set(collapse);
    let c = open()?;
    settle();
    __with_tcb_mut(c.client, |t| t.nagle_enabled = false);
    for _ in 0..2 {
        expect(send_errno(c.client, &[7; 100]), Ok(100), "send")?;
    }
    let len = |t: &tcp_core::Tcb| crate::tcp::recovery::resend_len(t, t.snd_una, 1000);
    __with_tcb(c.client, len).ok_or("the connection is gone")
}

/// `net.ipv4.tcp_retrans_collapse`: whether a segment that is sent again takes the small
/// one after it along.
fn smoke_tcp_e2e_retrans_collapse() -> TestResult {
    let result = [sent_again_at_once(1), sent_again_at_once(0)];
    narf_lib::sysctl::tcp::__reset_for_test();
    finish(match result {
        [Ok(200), Ok(100)] => Ok(()),
        [Err(why), _] | [_, Err(why)] => Err(why),
        _ => Err("tcp_retrans_collapse does not decide what is sent again together"),
    })
}
kernel_test_in!("net/tcp_e2e", smoke_tcp_e2e_retrans_collapse);
