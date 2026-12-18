// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CRIU restore refusal classification (#4054 whole-issue).
//!
//! Some checkpointed state cannot be restored honestly:
//! connected TCP sockets (the peer's state is not in the image),
//! GPU contexts, io_uring rings. The restore plan must refuse
//! those by name before touching the task tree, never silently
//! drop them. This module classifies image inventory items into
//! restorable vs refused-by-name, with the reason a user sees.

use alloc::string::String;
use alloc::vec::Vec;

/// One item found in a checkpoint image inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InventoryItem {
    /// Regular file descriptor.
    PlainFile,
    /// Directory descriptor.
    Directory,
    /// Anonymous memory mapping.
    AnonMapping,
    /// File-backed mapping.
    FileMapping,
    /// Listening TCP socket.
    TcpListener,
    /// Connected TCP socket.
    TcpConnected,
    /// Bound UDP socket.
    UdpSocket,
    /// Unix stream socket pair (both ends in image).
    UnixPair,
    /// GPU device context.
    GpuContext,
    /// io_uring ring.
    IoUring,
    /// POSIX timer.
    PosixTimer,
    /// Signal handler state.
    SignalState,
}

/// Why an item refuses restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Peer state is not in the image.
    ConnectedTcp,
    /// Device state cannot be reconstructed.
    GpuContext,
    /// Ring state is kernel-internal.
    IoUring,
}

impl Refusal {
    /// User-facing reason.
    pub const fn reason(self) -> &'static str {
        match self {
            Refusal::ConnectedTcp => "connected TCP socket: peer state not in image",
            Refusal::GpuContext => "GPU context: device state cannot be restored",
            Refusal::IoUring => "io_uring ring: kernel-internal state",
        }
    }
}

/// Classify one inventory item: `None` restores, `Some` refuses.
pub fn classify(item: InventoryItem) -> Option<Refusal> {
    match item {
        InventoryItem::TcpConnected => Some(Refusal::ConnectedTcp),
        InventoryItem::GpuContext => Some(Refusal::GpuContext),
        InventoryItem::IoUring => Some(Refusal::IoUring),
        _ => None,
    }
}

/// The verdict over a whole image inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryVerdict {
    /// Items that can restore.
    pub restorable: usize,
    /// Refusal reasons, deduplicated, in first-seen order.
    pub refusals: Vec<String>,
}

impl InventoryVerdict {
    /// May restore proceed?
    pub fn may_restore(&self) -> bool {
        self.refusals.is_empty()
    }
}

/// Classify a whole inventory. Restore proceeds only with zero
/// refusals; partial restore of a tree with a refused item
/// would resurrect a process missing state it expects.
pub fn classify_inventory(items: &[InventoryItem]) -> InventoryVerdict {
    let mut verdict = InventoryVerdict {
        restorable: 0,
        refusals: Vec::new(),
    };
    for item in items {
        match classify(*item) {
            None => verdict.restorable += 1,
            Some(refusal) => {
                let reason = String::from(refusal.reason());
                if !verdict.refusals.contains(&reason) {
                    verdict.refusals.push(reason);
                }
            }
        }
    }
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restorable_inventory() {
        let v = classify_inventory(&[
            InventoryItem::PlainFile,
            InventoryItem::AnonMapping,
            InventoryItem::TcpListener,
            InventoryItem::UnixPair,
        ]);
        assert!(v.may_restore());
        assert_eq!(v.restorable, 4);
    }

    #[test]
    fn refusals_named_and_deduplicated() {
        let v = classify_inventory(&[
            InventoryItem::PlainFile,
            InventoryItem::TcpConnected,
            InventoryItem::TcpConnected,
            InventoryItem::GpuContext,
        ]);
        assert!(!v.may_restore());
        assert_eq!(v.refusals.len(), 2);
        assert!(v.refusals[0].contains("connected TCP"));
    }
}
