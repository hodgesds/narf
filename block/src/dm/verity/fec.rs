// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-verity-fec.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! Forward error correction for the `verity` target
//! (`veritysetup --fec-device`).
//!
//! The data blocks, the hash tree and whatever follows it up to
//! `fec_blocks` are taken as one run of blocks, and laid out in `rsn`
//! columns of `rounds` blocks each. A codeword takes one byte from every
//! column, all at the same place, and `roots` parity bytes from the parity
//! device. So a damaged block costs each codeword it touches one byte, and
//! `roots` whole columns can be lost as long as the hashes tell which.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use super::super::{parse_sector, TableDevice, TargetContext};
use super::reed_solomon::{self, N};
use super::{block_count, inval, log, Tree, Verity, MAX_REPORTED};
use crate::dm_crypt::{errno, CtrError};

/// `DM_VERITY_OPTS_FEC`: the arguments the options take.
pub(super) const OPTION_ARGS: usize = 8;
/// `DM_VERITY_FEC_RSM - DM_VERITY_FEC_MAX_RSN` and `... MIN_RSN`.
const MIN_ROOTS: u64 = 2;
const MAX_ROOTS: u64 = 24;

const DEVICE: &str = "use_fec_from_device";
const BLOCKS: &str = "fec_blocks";
const START: &str = "fec_start";
const ROOTS: &str = "fec_roots";

pub(super) fn is_option(name: &str) -> bool {
    matches!(name, DEVICE | BLOCKS | START | ROOTS)
}

/// The options as they are parsed.
#[derive(Default)]
pub(super) struct Options {
    device: Option<TcbArc<TableDevice>>,
    blocks: u64,
    start: u64,
    roots: usize,
}

impl Options {
    /// `verity_fec_parse_opt_args`.
    pub(super) fn parse(
        &mut self,
        context: &mut TargetContext<'_>,
        name: &str,
        value: &str,
        data_bits: u32,
    ) -> Result<(), CtrError> {
        match name {
            DEVICE => {
                if self.device.is_some() {
                    return Err(inval("FEC device already specified"));
                }
                let device = context
                    .get_device(value)
                    .map_err(|e| CtrError::new("FEC device lookup failed", e))?;
                self.device = Some(device);
            }
            BLOCKS => {
                self.blocks = block_count(value, data_bits).ok_or(inval("Invalid fec_blocks"))?;
            }
            START => {
                self.start = block_count(value, data_bits).ok_or(inval("Invalid fec_start"))?;
            }
            _ => {
                self.roots = parse_sector(value)
                    .filter(|n| (MIN_ROOTS..=MAX_ROOTS).contains(n))
                    .ok_or(inval("Invalid fec_roots"))? as usize;
            }
        }
        Ok(())
    }

    /// `verity_fec_ctr`: check them against the tree. Without a device the
    /// others mean nothing.
    pub(super) fn finish(self, tree: &Tree) -> Result<Option<Fec>, CtrError> {
        let Some(device) = self.device else {
            return Ok(None);
        };
        if tree.data_bits != tree.hash_bits {
            return Err(inval("Block sizes must match to use FEC"));
        }
        if self.roots == 0 {
            return Err(inval("Missing fec_roots"));
        }
        if self.blocks == 0 {
            return Err(inval("Missing fec_blocks"));
        }
        let hash_blocks = tree.hash_end - tree.hash_start;
        if self.blocks < tree.data_blocks.saturating_add(hash_blocks) {
            return Err(inval("Invalid fec_blocks"));
        }
        let shift = tree.data_bits - 9;
        let rounds = self.blocks.div_ceil((N - self.roots) as u64);
        // Whatever follows the tree is read through the hash device.
        let extra = tree
            .hash_start
            .checked_add(self.blocks - tree.data_blocks)
            .ok_or(inval("Invalid fec_blocks"))?;
        if tree.hash.sectors() >> shift < extra {
            return Err(CtrError::new(
                "Hash device is too small for fec_blocks",
                errno::E2BIG,
            ));
        }
        if (device.sectors() >> shift).saturating_sub(self.start) < rounds * self.roots as u64 {
            return Err(CtrError::new("FEC device is too small", errno::E2BIG));
        }
        if tree.data.sectors() >> shift < tree.data_blocks {
            return Err(CtrError::new("Data device is too small", errno::E2BIG));
        }
        Ok(Some(Fec {
            device,
            blocks: self.blocks,
            start: self.start,
            roots: self.roots,
            rounds,
            logged: AtomicU32::new(0),
        }))
    }
}

pub(super) struct Fec {
    device: TcbArc<TableDevice>,
    /// Blocks covered: data, tree and what follows it.
    blocks: u64,
    /// First parity block on the device.
    start: u64,
    /// Parity bytes per codeword.
    roots: usize,
    /// Blocks per column.
    rounds: u64,
    /// Repairs logged so far.
    logged: AtomicU32,
}

/// One column's block in the row being repaired.
struct Column {
    data: Vec<u8>,
    /// It could not be read.
    lost: bool,
    /// The digest it must have, for a data block.
    want: Option<Vec<u8>>,
}

impl Fec {
    /// The options as the status line shows them.
    pub(super) fn options(&self) -> [String; OPTION_ARGS] {
        [
            DEVICE.to_string(),
            self.device.text(),
            BLOCKS.to_string(),
            self.blocks.to_string(),
            START.to_string(),
            self.start.to_string(),
            ROOTS.to_string(),
            self.roots.to_string(),
        ]
    }

    /// `fec_read_bufs`: block `index` of the run, `None` past its end, where
    /// the encoder saw zeroes.
    fn column(&self, verity: &Verity, index: u64) -> Option<Column> {
        let tree = &verity.tree;
        if index >= self.blocks {
            return None;
        }
        let Some(in_tree) = index.checked_sub(tree.data_blocks) else {
            let read = tree.read_data(index);
            let want = verity.expected(index, None).ok();
            if want.as_deref().is_some_and(|w| verity.is_zero(w)) {
                return None;
            }
            return Some(match read {
                Ok(data) => Column {
                    data,
                    lost: false,
                    want,
                },
                Err(_) => Column::lost(tree),
            });
        };
        Some(match tree.read_hash(tree.hash_start + in_tree) {
            Ok(data) => Column {
                data,
                lost: false,
                want: None,
            },
            Err(_) => Column::lost(tree),
        })
    }

    /// `verity_fec_decode`: block `index` of the run, rebuilt so that its
    /// digest is `want`.
    pub(super) fn decode(&self, verity: &Verity, index: u64, want: &[u8]) -> Option<Vec<u8>> {
        let tree = &verity.tree;
        let size = 1usize << tree.data_bits;
        let row = index % self.rounds;
        let target = (index / self.rounds) as usize;
        let columns: Vec<Option<Column>> = (0..(N - self.roots) as u64)
            .map(|c| self.column(verity, c * self.rounds + row))
            .collect();

        // The parity of the row: `roots` bytes for each byte of the block.
        let mut parity = alloc::vec![0u8; size * self.roots];
        let first = self.start + row * self.roots as u64;
        for (block, out) in (first..).zip(parity.chunks_exact_mut(size)) {
            let sector = block << (tree.data_bits - 9);
            if self.device.read_sectors(sector, out).is_err() {
                self.log(tree, index, "parity read failed");
                return None;
            }
        }

        // Finding the bad blocks by their hashes is slow, so look for the
        // errors with the code alone first.
        if let Some(fixed) = self.rebuild(&columns, &parity, target, &[]) {
            if tree.digest(&fixed).is_ok_and(|d| d == want) {
                self.log(tree, index, "corrected");
                return Some(fixed);
            }
        }
        let mut erasures = Vec::new();
        for (position, column) in columns.iter().enumerate() {
            let Some(column) = column else {
                continue;
            };
            let bad = column.lost
                || column
                    .want
                    .as_ref()
                    .is_some_and(|want| tree.digest(&column.data).is_ok_and(|d| d != *want));
            if bad && erasures.len() < self.roots {
                erasures.push(position);
            }
        }
        let fixed = self
            .rebuild(&columns, &parity, target, &erasures)
            .filter(|fixed| tree.digest(fixed).is_ok_and(|d| d == want));
        let outcome = if fixed.is_some() {
            "corrected"
        } else {
            "failed to correct"
        };
        self.log(tree, index, outcome);
        fixed
    }

    /// Log what became of block `index`, unless a bad disk has filled the
    /// log already.
    fn log(&self, tree: &Tree, index: u64, outcome: &str) {
        if self.logged.fetch_add(1, Ordering::Relaxed) < MAX_REPORTED {
            log(&format!("{}: FEC {index}: {outcome}", tree.data.text()));
        }
    }

    /// `fec_decode_bufs`: decode every codeword of the row and keep the
    /// bytes of column `target`.
    fn rebuild(
        &self,
        columns: &[Option<Column>],
        parity: &[u8],
        target: usize,
        erasures: &[usize],
    ) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(parity.len() / self.roots);
        let mut code = [0u8; N];
        let (message, check) = (N - self.roots, self.roots);
        for (at, parity) in parity.chunks_exact(check).enumerate() {
            for (byte, column) in code[..message].iter_mut().zip(columns) {
                *byte = column.as_ref().map_or(0, |c| c.data[at]);
            }
            code[message..].copy_from_slice(parity);
            reed_solomon::decode(&mut code, self.roots, erasures)?;
            out.push(code[target]);
        }
        Some(out)
    }
}

impl Column {
    fn lost(tree: &Tree) -> Self {
        Self {
            data: alloc::vec![0; 1 << tree.data_bits],
            lost: true,
            want: None,
        }
    }
}
