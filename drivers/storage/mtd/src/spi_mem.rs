// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2018 Exceet Electronics GmbH
// Copyright (C) 2018 Bootlin
// Linux sources for portions of this file:
// - drivers/spi/spi-mem.c, include/linux/spi/spi-mem.h (GPL-2.0+)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/spi/spi-mem.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/linux/spi/spi-mem.h
//   Original authors: Boris Brezillon, Peter Pan, Frieder Schrempf
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `spi-mem`: the memory-operation interface SPI flash drivers use.
//!
//! A memory operation is one chip-select-low sequence of an opcode,
//! an optional address, optional dummy bytes and an optional data
//! phase in one direction (`struct spi_mem_op`). Flash drivers build
//! these and a [`SpiMem`] runs them; a controller with a dedicated
//! flash engine can implement [`SpiMem`] itself, and
//! [`SpiDeviceMem`] runs them on any plain SPI controller through an
//! exclusive [`narf_drivers_spi::SpiDevice`] lease, the way
//! `spi_mem_exec_op()` falls back to a `spi_message` when the
//! controller has no `mem_ops`.
//!
//! Only the single-line (1-1-1) protocol is modelled: NARF's SPI
//! controllers drive one data line.

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_drivers_spi::{SpiDevice, SpiError};

use crate::MtdError;

/// The data phase of a [`SpiMemOp`].
#[derive(Debug)]
pub enum SpiMemData<'a> {
    /// No data phase (`SPI_MEM_OP_NO_DATA`).
    None,
    /// Read into the buffer (`SPI_MEM_OP_DATA_IN`).
    In(&'a mut [u8]),
    /// Write the buffer (`SPI_MEM_OP_DATA_OUT`).
    Out(&'a [u8]),
}

impl SpiMemData<'_> {
    /// Bytes in the data phase.
    pub fn len(&self) -> usize {
        match self {
            SpiMemData::None => 0,
            SpiMemData::In(b) => b.len(),
            SpiMemData::Out(b) => b.len(),
        }
    }

    /// `true` when there is no data phase or it is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `struct spi_mem_op` for the 1-1-1 protocol.
#[derive(Debug)]
pub struct SpiMemOp<'a> {
    /// Instruction opcode, sent first.
    pub opcode: u8,
    /// Address bytes (0, 3 or 4), sent most significant first.
    pub addr_nbytes: u8,
    /// Address value.
    pub addr: u64,
    /// Dummy bytes after the address.
    pub dummy_nbytes: u8,
    /// Data phase.
    pub data: SpiMemData<'a>,
}

impl<'a> SpiMemOp<'a> {
    /// An opcode with no address, dummy or data.
    pub fn cmd(opcode: u8) -> Self {
        Self {
            opcode,
            addr_nbytes: 0,
            addr: 0,
            dummy_nbytes: 0,
            data: SpiMemData::None,
        }
    }

    /// Add an address phase.
    pub fn with_addr(mut self, nbytes: u8, addr: u64) -> Self {
        self.addr_nbytes = nbytes;
        self.addr = addr;
        self
    }

    /// Add dummy bytes.
    pub fn with_dummy(mut self, nbytes: u8) -> Self {
        self.dummy_nbytes = nbytes;
        self
    }

    /// Add a data-in phase.
    pub fn data_in(mut self, buf: &'a mut [u8]) -> Self {
        self.data = SpiMemData::In(buf);
        self
    }

    /// Add a data-out phase.
    pub fn data_out(mut self, buf: &'a [u8]) -> Self {
        self.data = SpiMemData::Out(buf);
        self
    }

    /// Opcode, address and dummy bytes as they go on the wire: the
    /// opcode, the address most significant byte first, then the
    /// dummy bytes as `0xff` (`spi_mem_exec_op()`).
    pub fn header(&self) -> Vec<u8> {
        let mut h = Vec::with_capacity(1 + self.addr_nbytes as usize + self.dummy_nbytes as usize);
        h.push(self.opcode);
        for i in (0..self.addr_nbytes).rev() {
            h.push((self.addr >> (8 * i as u32)) as u8);
        }
        h.resize(h.len() + self.dummy_nbytes as usize, 0xff);
        h
    }
}

/// A SPI memory that runs [`SpiMemOp`]s (`struct spi_mem` with its
/// controller's `exec_op`).
pub trait SpiMem: Send + core::fmt::Debug {
    /// `spi_mem_exec_op()`: run `op` as one chip-select-low sequence.
    fn exec_op(&mut self, op: &mut SpiMemOp<'_>) -> Result<(), MtdError>;

    /// `spi_mem_adjust_op_size()`: the most data bytes one operation
    /// with `header_len` bytes of opcode, address and dummy can move.
    /// `None` when even the header does not fit.
    fn max_data_len(&self, _header_len: usize) -> Option<usize> {
        Some(usize::MAX)
    }
}

/// The `-errno` a SPI controller error becomes.
pub fn spi_error(e: SpiError) -> MtdError {
    match e {
        SpiError::BufferTooLarge => MtdError::Invalid,
        _ => MtdError::Io,
    }
}

/// A [`SpiMem`] over an exclusive [`SpiDevice`] lease: each operation
/// is one [`SpiDevice::transaction`] whose write phase is the header
/// (plus the data for a data-out operation) and whose read phase is
/// the data-in buffer.
#[derive(Debug)]
pub struct SpiDeviceMem {
    dev: Box<dyn SpiDevice>,
    max_message: usize,
}

impl SpiDeviceMem {
    /// Wrap `dev`. `max_message` is the largest transaction, header
    /// included, the controller moves (`spi_max_message_size()`);
    /// `usize::MAX` when it has no limit.
    pub fn new(dev: Box<dyn SpiDevice>, max_message: usize) -> Self {
        Self { dev, max_message }
    }
}

impl SpiMem for SpiDeviceMem {
    fn exec_op(&mut self, op: &mut SpiMemOp<'_>) -> Result<(), MtdError> {
        let mut write = op.header();
        if write.len() + op.data.len() > self.max_message {
            return Err(MtdError::Invalid);
        }
        match &mut op.data {
            SpiMemData::None => self.dev.transaction(&write, &mut []),
            SpiMemData::Out(buf) => {
                write.extend_from_slice(buf);
                self.dev.transaction(&write, &mut [])
            }
            SpiMemData::In(buf) => self.dev.transaction(&write, buf),
        }
        .map_err(spi_error)
    }

    fn max_data_len(&self, header_len: usize) -> Option<usize> {
        match self.max_message.checked_sub(header_len) {
            Some(0) | None => None,
            Some(n) => Some(n),
        }
    }
}
