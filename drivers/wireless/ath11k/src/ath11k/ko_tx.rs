//! Copy-mode module TX ownership: admission lasts through terminal device
//! status, and out-of-order statuses retire through one FIFO frontier.
use alloc::{collections::VecDeque, vec::Vec};

/// One TCL ring leaves one descriptor empty to distinguish full from empty.
/// The module currently binds only WCN6855, with one 512-entry TCL ring.
pub const RING_LEN: u32 = super::dp::DP_TCL_DATA_RING_SIZE;
pub const CAPACITY: usize = RING_LEN as usize - 1;
pub const BATCH: usize = 64;

#[derive(Debug)]
pub struct Queued {
    pub ticket: u64,
    pub frame: Vec<u8>,
}
#[derive(Debug)]
enum Status {
    Submitting,
    Waiting(u32),
    Done,
}
#[derive(Debug)]
struct Pending {
    ticket: u64,
    len: usize,
    status: Status,
}
#[derive(Debug)]
pub struct CopyTx {
    queued: VecDeque<Queued>,
    pending: VecDeque<Pending>,
    next_ticket: u64,
    cursor: usize,
}
impl CopyTx {
    pub fn new() -> Self {
        Self {
            queued: VecDeque::with_capacity(CAPACITY),
            pending: VecDeque::with_capacity(CAPACITY),
            next_ticket: 0,
            cursor: 0,
        }
    }
    pub fn admit(&mut self, frame: &[u8]) -> bool {
        if self.queued.len() + self.pending.len() >= CAPACITY {
            return false;
        }
        let ticket = self.next_ticket;
        self.next_ticket = self.next_ticket.wrapping_add(1);
        self.queued.push_back(Queued {
            ticket,
            frame: frame.to_vec(),
        });
        true
    }
    /// Reserve pending records before releasing the admission lock. A producer
    /// cannot reclaim a slot while an async submission is in progress.
    pub fn take_batch(&mut self) -> Vec<Queued> {
        let mut batch = Vec::with_capacity(self.queued.len().min(BATCH));
        for _ in 0..BATCH {
            let Some(q) = self.queued.pop_front() else {
                break;
            };
            self.pending.push_back(Pending {
                ticket: q.ticket,
                len: q.frame.len(),
                status: Status::Submitting,
            });
            batch.push(q);
        }
        batch
    }
    pub fn submitted(&mut self, ticket: u64, id: Result<u32, i32>) {
        if let Some(p) = self.pending.iter_mut().find(|p| p.ticket == ticket) {
            p.status = match id {
                Ok(id) => Status::Waiting(id),
                Err(_) => Status::Done,
            };
        }
    }
    /// Rotate the bounded status scan: an incomplete head never hides later
    /// completions, and statuses consumed out of order remain terminal locally.
    pub fn poll_ids(&mut self) -> Vec<(u64, u32)> {
        let n = self.pending.len();
        let mut ids = Vec::new();
        if n != 0 {
            for _ in 0..n.min(BATCH) {
                self.cursor %= n;
                let p = &self.pending[self.cursor];
                if let Status::Waiting(id) = p.status {
                    ids.push((p.ticket, id));
                }
                self.cursor += 1;
            }
        }
        ids
    }
    pub fn terminal(&mut self, ticket: u64) {
        if let Some(p) = self.pending.iter_mut().find(|p| p.ticket == ticket) {
            p.status = Status::Done;
        }
    }
    pub fn retirable(&self) -> (u32, u64) {
        self.pending
            .iter()
            .take_while(|p| matches!(p.status, Status::Done))
            .fold((0, 0), |(packets, bytes), p| {
                (packets + 1, bytes + p.len as u64)
            })
    }
    /// Release before calling the host's matching completion: its wake may
    /// synchronously enqueue another frame. A host error fails the whole queue.
    pub fn retire(&mut self, packets: u32) {
        for _ in 0..packets {
            self.pending.pop_front();
        }
        self.cursor = self.cursor.saturating_sub(packets as usize);
    }
    pub fn has_queued(&self) -> bool {
        !self.queued.is_empty()
    }
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }
    pub fn cancel_ids(&self) -> Vec<u32> {
        self.pending
            .iter()
            .filter_map(|p| match p.status {
                Status::Waiting(id) => Some(id),
                _ => None,
            })
            .collect()
    }
    /// Lifecycle callers hold the TX service gate, with host admission closed.
    pub fn clear(&mut self) {
        self.queued.clear();
        self.pending.clear();
        self.cursor = 0;
    }
}

impl Default for CopyTx {
    fn default() -> Self {
        Self::new()
    }
}

/// Recheck under the TX gate: a newer association/lifecycle operation can
/// complete after the loss observer released MAC to acquire this gate.
pub fn link_loss_cleanup_needed(link_up: bool, suspended: bool, dead: bool) -> bool {
    !link_up && !suspended && !dead
}
