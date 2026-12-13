// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/mac80211/tx.c (TX queue eligibility). See LICENSES.md.

use narf_net_queue::QueueReadiness;
use narf_wireless::txq::{TxPacket, TxQueues};

#[derive(Debug, PartialEq, Eq)]
struct Packet {
    id: u8,
    len: usize,
}

impl TxPacket for Packet {
    fn flow_hash(&self) -> u32 {
        1
    }

    fn packet_len(&self) -> usize {
        self.len
    }

    fn retained_bytes(&self) -> usize {
        self.len
    }
}

const BEST_EFFORT_TID: u8 = 0;
const VOICE_TID: u8 = 6;
const BEST_EFFORT_QUEUE: u16 = 64;
const VOICE_QUEUE: u16 = 491;

struct Radio {
    blocked: Option<u16>,
}

impl QueueReadiness<u8> for Radio {
    fn can_dequeue(&self, tid: u8) -> bool {
        let queue = match tid {
            BEST_EFFORT_TID => BEST_EFFORT_QUEUE,
            VOICE_TID => VOICE_QUEUE,
            _ => return false,
        };
        self.blocked != Some(queue)
    }
}

#[test]
fn stalled_best_effort_leaves_voice_and_another_radio_runnable() {
    let mut first = TxQueues::default();
    let mut second = TxQueues::default();
    let mut first_radio = Radio {
        blocked: Some(BEST_EFFORT_QUEUE),
    };
    let second_radio = Radio { blocked: None };
    for (tid, id) in [(BEST_EFFORT_TID, 1), (BEST_EFFORT_TID, 2), (VOICE_TID, 3)] {
        assert!(first.enqueue(tid, 0, Packet { id, len: 1200 }).is_empty());
    }
    assert!(second
        .enqueue(BEST_EFFORT_TID, 0, Packet { id: 4, len: 1200 })
        .is_empty());

    assert_eq!(
        first
            .dequeue(0, &first_radio)
            .map(|(tid, packet)| (tid, packet.id)),
        Some((VOICE_TID, 3))
    );
    assert_eq!(first.dequeue(0, &first_radio), None);
    assert_eq!(first.len_tid(BEST_EFFORT_TID), 2);
    assert_eq!(
        second
            .dequeue(0, &second_radio)
            .map(|(_, packet)| packet.id),
        Some(4)
    );

    first_radio.blocked = None;
    assert_eq!(
        first.dequeue(0, &first_radio).map(|(_, packet)| packet.id),
        Some(1)
    );
    assert_eq!(
        first.dequeue(0, &first_radio).map(|(_, packet)| packet.id),
        Some(2)
    );
    assert!(first.is_empty());
}

#[test]
fn empty_packet_still_counts_toward_the_queue_limit() {
    let mut queues = TxQueues::with_limits(0, usize::MAX);
    assert_eq!(
        queues.enqueue(0, 0, Packet { id: 1, len: 0 }),
        [Packet { id: 1, len: 0 }]
    );
    assert!(queues.is_empty());
}
