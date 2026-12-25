// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Linux sources for this file:
// - drivers/message/fusion/mptbase.c (mpt_config, mptbase_sas_persist_operation,
//   mpt_read_ioc_pg_1) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptbase.c
// - drivers/message/fusion/mptspi.c (mptscsih_quiesce_raid) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptspi.c
// Modified 2026-12-24: rewritten in Rust for NARF; one page buffer serves all
// requests in turn.
// Linux kernel credits: see LICENSES.md.

//! Configuration pages: what the controller knows about itself, its ports,
//! and what is attached. Process context, no gate held.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::adapter::{Adapter, Lost, OwnFrame};
use crate::mpi::{self, db, status, Fields, Page, PageAction, PageHeader, Reply, Request};

/// Linux `mpt_config`'s default.
const CONFIG_MS: u64 = 15_000;
const CONTROL_MS: u64 = 10_000;
/// Reply coalescing longer than this many microseconds costs more than it
/// saves (Linux `MPT_COALESCING_TIMEOUT`).
const COALESCING_US: u32 = 0x10;

/// Why a page could not be had.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageError {
    /// There is no such page, or nothing at the address it is about.
    None,
    /// The controller did not answer, or was reset meanwhile.
    Failed,
}

/// A page and how the controller names it.
#[derive(Clone, Debug)]
pub struct Found {
    pub header: PageHeader,
    pub data: Vec<u8>,
}

impl Adapter {
    /// Send one request of the driver's own. A controller that does not
    /// answer is reset, and asked once more.
    fn ask(
        &self,
        ms: u64,
        build: &mut dyn FnMut(&Self) -> Request,
        done: &mut dyn FnMut(&Self, &Reply),
    ) -> Result<Reply, PageError> {
        for _ in 0..2 {
            let seen = self.resets.load(Ordering::Acquire);
            let r = {
                let _g = self.base();
                if self.ioc.state() != db::OPERATIONAL {
                    return Err(PageError::Failed);
                }
                if self.is_stuck(OwnFrame::Base) {
                    // The page buffer is not free either.
                    Err(Lost::TimedOut)
                } else {
                    let r = self.exchange(OwnFrame::Base, &build(self), ms);
                    if let Ok(r) = &r {
                        done(self, r);
                    }
                    r
                }
            };
            match r {
                Ok(r) => return Ok(r),
                Err(Lost::TimedOut) => self.unstick(seen),
                Err(Lost::Busy | Lost::Reset) => return Err(PageError::Failed),
            }
        }
        Err(PageError::Failed)
    }

    fn check(r: &Reply) -> Result<(), PageError> {
        match r.status() {
            status::SUCCESS => Ok(()),
            status::CONFIG_INVALID_PAGE => Err(PageError::None),
            _ => Err(PageError::Failed),
        }
    }

    /// How large `page` is, if there is one.
    pub fn page_header(&self, page: Page, address: u32) -> Result<PageHeader, PageError> {
        let ask = PageHeader::of(page);
        let r = self.ask(
            CONFIG_MS,
            &mut |a| mpi::config(PageAction::Header, &ask, address, a.ioc.fmt, u64::MAX),
            &mut |_, _| {},
        )?;
        Self::check(&r)?;
        let h = ask.parse(&r);
        if h.is_empty() {
            return Err(PageError::None);
        }
        if h.len() > self.page().len() {
            return Err(PageError::Failed);
        }
        Ok(h)
    }

    fn read_as(&self, action: PageAction, page: Page, address: u32) -> Result<Found, PageError> {
        let header = self.page_header(page, address)?;
        let mut data = alloc::vec![0u8; header.len()];
        let r = self.ask(
            CONFIG_MS,
            &mut |a| {
                mpi::config(
                    action,
                    &header,
                    address,
                    a.ioc.fmt,
                    a.page().dma_addr().raw(),
                )
            },
            &mut |a, _| {
                // SAFETY: the controller is done with the buffer, which is
                // ours for as long as the gate is held; the length was
                // checked against it.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        a.page().cpu_ptr::<u8>(),
                        data.as_mut_ptr(),
                        data.len(),
                    );
                }
            },
        )?;
        Self::check(&r)?;
        Ok(Found { header, data })
    }

    /// The page as it is in force.
    pub fn read_page(&self, page: Page, address: u32) -> Result<Found, PageError> {
        self.read_as(PageAction::ReadCurrent, page, address)
    }

    /// The page as the board keeps it.
    pub fn read_nvram(&self, page: Page, address: u32) -> Result<Found, PageError> {
        self.read_as(PageAction::ReadNvram, page, address)
    }

    /// Write `data`, `header.len()` bytes of it unless the page grew.
    pub fn write_page(
        &self,
        action: PageAction,
        header: &PageHeader,
        address: u32,
        data: &[u8],
    ) -> Result<(), PageError> {
        if data.len() > self.page().len() {
            return Err(PageError::Failed);
        }
        let r = self.ask(
            CONFIG_MS,
            &mut |a| {
                // SAFETY: the buffer is ours for as long as the gate is held,
                // and nothing is under way with it.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        data.as_ptr(),
                        a.page().cpu_mut_ptr::<u8>(),
                        data.len(),
                    );
                }
                let dma = a.page().dma_addr().raw();
                mpi::config(action, header, address, a.ioc.fmt, dma).copy(
                    28,
                    a.ioc.fmt.single(true, data.len() as u32, dma).as_bytes(),
                )
            },
            &mut |_, _| {},
        )?;
        Self::check(&r)
    }

    /// Forget the persistent addresses of SAS devices that are not there.
    pub(crate) fn clear_not_present(&self) {
        let _ = self.ask(
            CONTROL_MS,
            &mut |_| mpi::sas_control(mpi::SAS_OP_CLEAR_NOT_PRESENT),
            &mut |_, _| {},
        );
    }

    /// Stop the RAID engine's own commands to the disk at `bus`:`id`, or let
    /// them go on. False if the controller did not even answer: as in Linux,
    /// what it answers does not matter.
    pub(crate) fn quiesce_raid(&self, quiesce: bool, bus: u8, id: u8) -> bool {
        self.ask(
            CONTROL_MS,
            &mut |a| mpi::raid_quiesce(quiesce, bus, id, a.ioc.fmt),
            &mut |_, _| {},
        )
        .is_ok()
    }

    /// Have replies not wait long for company.
    pub(crate) fn limit_coalescing(&self) {
        let Ok(Found { header, mut data }) = self.read_page(Page::IOC_1, 0) else {
            return;
        };
        if data.word(4) & 1 == 0 || data.word(8) <= COALESCING_US || data.len() < 12 {
            return;
        }
        data[8..12].copy_from_slice(&COALESCING_US.to_le_bytes());
        if self
            .write_page(PageAction::WriteCurrent, &header, 0, &data)
            .is_ok()
        {
            let _ = self.write_page(PageAction::WriteNvram, &header, 0, &data);
        }
    }

    /// The board's name, as manufacturing page 0 has it.
    pub fn board_name(&self) -> alloc::string::String {
        self.read_page(Page::MANUFACTURING_0, 0)
            .map(|p| {
                let b: [u8; 16] = p.data.at(28);
                b.iter()
                    .take_while(|c| **c != 0)
                    .filter(|c| c.is_ascii_graphic() || **c == b' ')
                    .map(|c| *c as char)
                    .collect()
            })
            .unwrap_or_default()
    }
}
