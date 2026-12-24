// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netfilter/nf_tables_api.c (nf_tables_commit,
// nf_tables_table_notify and its like, nft_commit_notify,
// nf_tables_gen_notify).
// Linux kernel credits: see LICENSES.md.

//! What a batch changed, for the members of `NFNLGRP_NFTABLES` (`nft
//! monitor`) and for a sender that asks for it with `NLM_F_ECHO` (`nft -e`).

use alloc::vec::Vec;

use super::{generation_message, Listing, Message};
use crate::netfilter::rules::{Chain, Rule, Table};
use crate::netlink_netfilter::{
    Sender, NLM_F_APPEND, NLM_F_CREATE, NLM_F_ECHO, NLM_F_EXCL, NLM_F_REPLACE,
};
use crate::nft_expr::{self, Expr};

/// `NFNLGRP_NFTABLES`.
const GROUP: u32 = 7;

/// `NLMSG_GOODSIZE`, up to which events share a datagram.
const DATAGRAM: usize = 3776;

/// The most bytes of events kept for one batch. That is far more than a
/// receive buffer holds: what is behind it would be lost all the same.
const MOST: usize = 4 << 20;

/// The events of a batch (`nft_net->notify_list`). By default none are made.
#[derive(Debug, Default)]
pub(super) struct Events {
    on: bool,
    /// Somebody else listens.
    listeners: bool,
    /// The generation that the batch makes.
    generation: u32,
    portid: u32,
    /// Each with whether its message asks for an echo.
    list: Vec<(bool, Vec<u8>)>,
    bytes: usize,
    lost: bool,
}

impl Events {
    pub(super) fn new(generation: u32, sender: &dyn Sender) -> Self {
        Self {
            on: true,
            listeners: sender.has_listeners(GROUP),
            generation,
            portid: sender.portid(),
            ..Self::default()
        }
    }

    fn wanted(&self, message: &Message<'_>) -> bool {
        self.on && (self.listeners || message.flags & NLM_F_ECHO != 0)
    }

    /// `nft_notify_enqueue`: note that `message` made or, if `deleted`,
    /// deleted what `show` shows. `flags` go into its header.
    pub(super) fn push(
        &mut self,
        message: &Message<'_>,
        flags: u16,
        deleted: bool,
        show: impl FnOnce(&Listing) -> Vec<u8>,
    ) {
        if !self.wanted(message) {
            return;
        }
        if self.bytes >= MOST {
            self.lost = true;
            return;
        }
        let mut event = show(&Listing {
            generation: self.generation,
            seq: message.seq,
            flags: flags | (message.flags & (NLM_F_CREATE | NLM_F_EXCL)),
            deleted,
        });
        set_portid(&mut event, self.portid);
        self.bytes += event.len();
        let echo = message.flags & NLM_F_ECHO != 0;
        self.list.push((echo, event));
    }

    /// `nf_tables_rule_notify`.
    pub(super) fn rule(
        &mut self,
        message: &Message<'_>,
        deleted: bool,
        table: &Table,
        chain: &Chain,
        rule: &Rule,
    ) {
        if !self.wanted(message) {
            return;
        }
        // The rule in front of one that is neither first nor last.
        let place = (!deleted).then(|| chain.position(rule.handle)).flatten();
        let before = place
            .filter(|at| at + 1 < chain.rules.len())
            .and_then(|at| at.checked_sub(1))
            .map(|at| chain.rules[at].handle);
        let flags = if message.flags & (NLM_F_APPEND | NLM_F_REPLACE) != 0 {
            NLM_F_APPEND
        } else {
            0
        };
        self.push(message, flags, deleted, |listing| {
            listing.rule(table, chain, rule, before, false)
        });
        if !deleted {
            return;
        }
        // `nf_tables_unbind_set`: its anonymous sets go with it.
        for expr in &rule.exprs {
            let Expr::Lookup { set, .. } = expr else {
                continue;
            };
            if let Some(set) = nft_expr::find_set(&table.sets, *set) {
                if set.is_anonymous() {
                    self.push(message, 0, true, |listing| listing.set(table, set));
                }
            }
        }
    }

    /// `nft_flush_table`: `table` is deleted with all that is in it.
    pub(super) fn table_gone(&mut self, message: &Message<'_>, table: &Table) {
        if !self.wanted(message) {
            return;
        }
        for chain in &table.chains {
            for rule in &chain.rules {
                self.rule(message, true, table, chain, rule);
            }
        }
        for set in table.sets.iter().filter(|set| !set.is_anonymous()) {
            self.push(message, 0, true, |listing| listing.set(table, set));
        }
        for chain in &table.chains {
            self.push(message, 0, true, |listing| listing.chain(table, chain));
        }
        self.push(message, 0, true, |listing| listing.table(table));
    }

    /// `nft_commit_notify` and `nf_tables_gen_notify`: send the events of the
    /// batch, which began with a message of `flags` and `seq`, and that there
    /// is a new generation.
    pub(super) fn send(self, flags: u16, seq: u32, sender: &dyn Sender) {
        let mut datagram: Option<(bool, Vec<u8>)> = None;
        for (echo, event) in self.list {
            if let Some((same, joined)) = &mut datagram {
                if *same == echo && joined.len() + event.len() < DATAGRAM {
                    joined.extend_from_slice(&event);
                    continue;
                }
            }
            if let Some((echo, joined)) = datagram.replace((echo, event)) {
                sender.notify(GROUP, echo, &joined);
            }
        }
        if let Some((echo, joined)) = datagram {
            sender.notify(GROUP, echo, &joined);
        }
        let echo = flags & NLM_F_ECHO != 0;
        if self.listeners || echo {
            let mut event = generation_message(self.generation, seq, sender);
            set_portid(&mut event, self.portid);
            sender.notify(GROUP, echo, &event);
        }
        if self.lost {
            sender.lost(GROUP);
        }
    }
}

/// Set `nlmsg_pid`.
fn set_portid(message: &mut [u8], portid: u32) {
    message[12..16].copy_from_slice(&portid.to_ne_bytes());
}
