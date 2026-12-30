// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_connection_sock.c (inet_csk_listen_stop,
// inet_reqsk_clone), net/core/sock_reuseport.c (reuseport_migrate_sock).
// Linux kernel credits: see LICENSES.md.

//! `net.ipv4.tcp_migrate_req`: what becomes of the connections that nobody accepted yet
//! when a listener of a `SO_REUSEPORT` group stops. Another one of the group takes them
//! over, the half-open ones too.

use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::core::{lookup_tcb, Tcb};
use super::listeners::others_of_group;
use super::mib::{self, Mib};
use super::state_machine::TcpState;

type Shared = TcbArc<IrqSafeSpinLock<Tcb>>;

/// The listener `from` stops, and `queue` are those of its `children` that only wait for
/// `accept`. If `net.ipv4.tcp_migrate_req` is on and it was one of a `SO_REUSEPORT`
/// group, the others take the children over, these in their order. Those that stay in
/// `children` have no owner.
pub(super) fn give_away(from: u32, children: &mut Vec<Shared>, queue: &[u32]) {
    let Some(listener) = lookup_tcb(from) else {
        return;
    };
    let on = listener.lock().ctl.migrate_req.is_on();
    let heirs = match on {
        true => others_of_group(&listener),
        false => return,
    };
    if heirs.is_empty() {
        return;
    }
    children.sort_by_cached_key(|child| {
        let id = child.lock().id;
        queue.iter().position(|&queued| queued == id)
    });
    children.retain(|child| !take_over(&heirs, child, from, queue));
}

/// `reuseport_migrate_sock`, `inet_csk_reqsk_queue_add`: one of `heirs` takes `child`
/// over. Whether it has an owner now.
fn take_over(heirs: &[Shared], child: &Shared, from: u32, queue: &[u32]) -> bool {
    let id = child.lock().id;
    let heir = &heirs[id as usize % heirs.len()];
    let ready = queue.contains(&id);
    let owner = {
        let mut l = heir.lock();
        if l.state != TcpState::Listen || l.listen_stopped {
            mib::count(&l, Mib::MigrateReqFailure, 1);
            return false;
        }
        let mut c = child.lock_nested(1);
        if c.parent_listener != Some(from) {
            // Accepted or ended meanwhile.
            return true;
        }
        c.parent_listener = Some(l.id);
        if c.in_syn_queue {
            l.syn_queue_len += 1;
            l.syn_queue_young += usize::from(c.syn_young);
        }
        if ready {
            l.accept_queue.push_back(id);
        }
        mib::count(&l, Mib::MigrateReqSuccess, 1);
        l.id
    };
    if ready {
        crate::readiness::notify(u64::from(owner));
    }
    true
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
    use narf_lib::sysctl::tcp::{__reset_for_test, INITIAL};

    use super::super::core::{
        self as tcp_core, __install_test_tcb, __with_tcb, __with_tcb_mut, listen, remove_tcb,
    };
    use super::*;

    const LOCAL: [u8; 4] = [10, 0, 141, 1];
    const PORT: u16 = 7_807;

    /// A listener with a half-open child and two that wait for `accept`, and another one
    /// of its group: the ids, children first.
    fn group() -> Option<([u32; 3], [u32; 2])> {
        tcp_core::__reset_for_test();
        let [a, b] = [(); 2].map(|()| listen(LOCAL, PORT, 4).ok());
        let (a, b) = (a?, b?);
        let children = [(45_301, true), (45_302, false), (45_303, false)].map(|(port, half)| {
            let state = match half {
                true => TcpState::SynReceived,
                false => TcpState::Established,
            };
            let id = __install_test_tcb(LOCAL, PORT, [10, 0, 141, 2], port, state);
            __with_tcb_mut(id, |t| {
                t.parent_listener = Some(a);
                (t.in_syn_queue, t.syn_young) = (half, half);
            });
            id
        });
        __with_tcb_mut(a, |l| {
            (l.syn_queue_len, l.syn_queue_young) = (1, 1);
            // The other way round than they are numbered.
            l.accept_queue.extend([children[2], children[1]]);
        });
        Some((children, [a, b]))
    }

    /// The accept queue, the half-open ones, which children are left, and the children.
    type Stopped = (Vec<u32>, usize, [bool; 3], [u32; 3]);

    /// What the second listener has and which of the children are left, after the first
    /// one stopped.
    fn after_the_first_stops(on: i64) -> Option<Stopped> {
        __reset_for_test();
        INITIAL.migrate_req.set(on);
        let (children, [a, b]) = group()?;
        remove_tcb(a);
        let (queue, half_open) = __with_tcb(b, |l| {
            (l.accept_queue.iter().copied().collect(), l.syn_queue_len)
        })?;
        let left = children.map(|id| lookup_tcb(id).is_some());
        tcp_core::__reset_for_test();
        __reset_for_test();
        Some((queue, half_open, left, children))
    }

    /// `inet_csk_listen_stop`: with `net.ipv4.tcp_migrate_req` the connections of a
    /// listener that stops go to another one of its `SO_REUSEPORT` group, in their order,
    /// and else they end with it.
    fn connections_go_to_another_listener() -> TestResult {
        let before = mib::get(0, Mib::MigrateReqSuccess);
        let Some((queue, half_open, left, [_, first, second])) = after_the_first_stops(1) else {
            return TestResult::Fail("setup: listen failed");
        };
        kt_assert_eq!(queue, [second, first]);
        kt_assert_eq!((half_open, left), (1, [true; 3]));
        kt_assert_eq!(mib::get(0, Mib::MigrateReqSuccess) - before, 3);
        let without = after_the_first_stops(0);
        kt_assert!(
            without.is_some_and(
                |(queue, half, left, _)| (queue.len(), half, left) == (0, 0, [false; 3])
            ),
            "connections go to another listener without the sysctl"
        );
        TestResult::Pass
    }
    kernel_test_in!("net/tcp/migrate", connections_go_to_another_listener);
}
