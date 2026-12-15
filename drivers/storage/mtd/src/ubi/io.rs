// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) International Business Machines Corp., 2006
// Copyright (c) Nokia Corporation, 2006, 2007
// Linux sources for portions of this file:
// - drivers/mtd/ubi/io.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/io.c
//   Original author: Artem Bityutskiy
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The UBI input/output sub-system (`io.c`): PEB reads, writes and
//! erases with retries and torture testing, bad-PEB checks, and the
//! EC and VID header formats on flash.

use alloc::vec;

use super::media::*;
use super::{check_pattern, Ubi, UbiError, UBI_IO_RETRIES};

/// Outcome of reading an EC or VID header (`UBI_IO_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum HdrStatus {
    /// A valid header (`0`).
    Ok,
    /// A valid header, read with corrected bitflips
    /// (`UBI_IO_BITFLIPS`).
    Bitflips,
    /// Only 0xFF bytes: nothing was written there (`UBI_IO_FF`).
    Ff,
    /// Only 0xFF bytes, with an MTD read error (`UBI_IO_FF_BITFLIPS`).
    FfBitflips,
    /// Bad magic or CRC (`UBI_IO_BAD_HDR`).
    BadHdr,
    /// Bad magic or CRC with an ECC error (`UBI_IO_BAD_HDR_EBADMSG`).
    BadHdrEbadmsg,
}

/// The `torture_peb()` patterns.
const PATTERNS: [u8; 3] = [0xa5, 0x5a, 0x00];

impl Ubi {
    fn peb_addr(&self, pnum: u32, offset: u32) -> u64 {
        pnum as u64 * self.peb_size as u64 + offset as u64
    }

    /// `ubi_io_read()`: read `buf.len()` bytes at `offset` of PEB
    /// `pnum`. `Ok(true)` means the data was read with corrected
    /// bitflips (`UBI_IO_BITFLIPS`). [`UbiError::BadMsg`] is an
    /// uncorrectable ECC error; `buf` is still filled as far as the
    /// device could read it.
    pub fn io_read(&self, buf: &mut [u8], pnum: u32, offset: u32) -> Result<bool, UbiError> {
        debug_assert!(pnum < self.peb_count);
        debug_assert!(offset as usize + buf.len() <= self.peb_size as usize);
        let addr = self.peb_addr(pnum, offset);
        let mut retries = 0;
        loop {
            match self.mtd.read(addr, buf) {
                Ok(st) if st.needs_scrub => {
                    self.msg(format_args!("fixable bit-flip detected at PEB {pnum}"));
                    return Ok(true);
                }
                Ok(_) => return Ok(false),
                Err(e) => {
                    let e = UbiError::from(e);
                    let ecc = if e == UbiError::BadMsg {
                        " (ECC error)"
                    } else {
                        ""
                    };
                    if retries < UBI_IO_RETRIES {
                        retries += 1;
                        self.warn(format_args!(
                            "error {}{} while reading {} bytes from PEB {}:{}, retry",
                            -e.errno(),
                            ecc,
                            buf.len(),
                            pnum,
                            offset
                        ));
                        continue;
                    }
                    self.err(format_args!(
                        "error {}{} while reading {} bytes from PEB {}:{}",
                        -e.errno(),
                        ecc,
                        buf.len(),
                        pnum,
                        offset
                    ));
                    return Err(e);
                }
            }
        }
    }

    /// `ubi_io_write()`: program `buf` at `offset` of PEB `pnum`.
    pub fn io_write(&self, buf: &[u8], pnum: u32, offset: u32) -> Result<(), UbiError> {
        debug_assert!(pnum < self.peb_count);
        debug_assert!(offset as usize + buf.len() <= self.peb_size as usize);
        debug_assert!(offset % self.hdrs_min_io_size == 0);
        debug_assert!(!buf.is_empty() && buf.len() % self.hdrs_min_io_size as usize == 0);
        if self.ro_mode {
            self.err(format_args!("read-only mode"));
            return Err(UbiError::ReadOnly);
        }
        self.mtd
            .write(self.peb_addr(pnum, offset), buf)
            .map(|_| ())
            .map_err(|e| {
                let e = UbiError::from(e);
                self.err(format_args!(
                    "error {} while writing {} bytes to PEB {}:{}",
                    -e.errno(),
                    buf.len(),
                    pnum,
                    offset
                ));
                e
            })
    }

    /// `ubi_io_read_data()`.
    pub fn io_read_data(&self, buf: &mut [u8], pnum: u32, offset: u32) -> Result<bool, UbiError> {
        self.io_read(buf, pnum, offset + self.leb_start)
    }

    /// `ubi_io_write_data()`.
    pub fn io_write_data(&self, buf: &[u8], pnum: u32, offset: u32) -> Result<(), UbiError> {
        self.io_write(buf, pnum, offset + self.leb_start)
    }

    /// `do_sync_erase()`.
    fn do_sync_erase(&self, pnum: u32) -> Result<(), UbiError> {
        if self.ro_mode {
            self.err(format_args!("read-only mode"));
            return Err(UbiError::ReadOnly);
        }
        let mut retries = 0;
        loop {
            match self.mtd.erase(self.peb_addr(pnum, 0), self.peb_size as u64) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let e = UbiError::from(e);
                    if retries < UBI_IO_RETRIES {
                        retries += 1;
                        self.warn(format_args!(
                            "error {} while erasing PEB {}, retry",
                            -e.errno(),
                            pnum
                        ));
                        continue;
                    }
                    self.err(format_args!(
                        "cannot erase PEB {}, error {}",
                        pnum,
                        -e.errno()
                    ));
                    return Err(e);
                }
            }
        }
    }

    /// `torture_peb()`: erase, check, program and verify each test
    /// pattern. Returns the number of erases done.
    fn torture_peb(&mut self, pnum: u32) -> Result<i32, UbiError> {
        self.msg(format_args!("run torture test for PEB {pnum}"));
        let mut buf = core::mem::take(&mut self.peb_buf);
        let r = self.torture_with(pnum, &mut buf);
        self.peb_buf = buf;
        match r {
            Err(UbiError::BadMsg) | Ok(false) => {
                self.err(format_args!(
                    "read problems on freshly erased PEB {pnum}, must be bad"
                ));
                Err(UbiError::Io)
            }
            Err(e) => Err(e),
            Ok(true) => {
                self.msg(format_args!(
                    "PEB {pnum} passed torture test, do not mark it as bad"
                ));
                Ok(PATTERNS.len() as i32)
            }
        }
    }

    /// The pattern loop of `torture_peb()`. `Ok(false)` is a read
    /// with bitflips on a fresh PEB.
    fn torture_with(&self, pnum: u32, buf: &mut [u8]) -> Result<bool, UbiError> {
        for &patt in PATTERNS.iter() {
            self.do_sync_erase(pnum)?;
            if self.io_read(buf, pnum, 0)? {
                return Ok(false);
            }
            if !check_pattern(buf, 0xFF) {
                self.err(format_args!("erased PEB {pnum}, but a non-0xFF byte found"));
                return Err(UbiError::Io);
            }
            buf.fill(patt);
            self.io_write(buf, pnum, 0)?;
            buf.fill(!patt);
            if self.io_read(buf, pnum, 0)? {
                return Ok(false);
            }
            if !check_pattern(buf, patt) {
                self.err(format_args!(
                    "pattern {patt:x} checking failed for PEB {pnum}"
                ));
                return Err(UbiError::Io);
            }
        }
        Ok(true)
    }

    /// `nor_erase_prepare()`: zero the EC and VID header magics
    /// before erasing a NOR PEB, so an interrupted erase cannot leave
    /// headers that still look valid.
    fn nor_erase_prepare(&self, pnum: u32) -> Result<(), UbiError> {
        let zero = [0u8; 4];
        let fail = |e: crate::MtdError| {
            self.err(format_args!(
                "cannot invalidate PEB {}, write returned {}",
                pnum,
                -e.errno()
            ));
            UbiError::Io
        };
        let addr = self.peb_addr(pnum, 0);
        if !matches!(
            self.io_read_ec_hdr(pnum, false),
            Ok((
                HdrStatus::BadHdrEbadmsg | HdrStatus::BadHdr | HdrStatus::Ff,
                _
            ))
        ) {
            self.mtd.write(addr, &zero).map_err(fail)?;
        }
        if !matches!(
            self.io_read_vid_hdr(pnum, false),
            Ok((
                HdrStatus::BadHdrEbadmsg | HdrStatus::BadHdr | HdrStatus::Ff,
                _
            ))
        ) {
            self.mtd
                .write(addr + self.vid_hdr_aloffset as u64, &zero)
                .map_err(fail)?;
        }
        Ok(())
    }

    /// `ubi_io_sync_erase()`: erase PEB `pnum`, torture-testing it
    /// first when `torture` is set. Returns how many times it was
    /// erased, to add to its erase counter.
    pub fn io_sync_erase(&mut self, pnum: u32, torture: bool) -> Result<i32, UbiError> {
        debug_assert!(pnum < self.peb_count);
        if self.ro_mode {
            self.err(format_args!("read-only mode"));
            return Err(UbiError::ReadOnly);
        }
        if self.nor_flash && self.mtd.writesize() == 1 {
            self.nor_erase_prepare(pnum)?;
        }
        let ret = if torture { self.torture_peb(pnum)? } else { 0 };
        self.do_sync_erase(pnum)?;
        Ok(ret + 1)
    }

    /// `ubi_io_is_bad()`.
    pub fn io_is_bad(&self, pnum: u32) -> Result<bool, UbiError> {
        if !self.bad_allowed {
            return Ok(false);
        }
        self.mtd.block_isbad(self.peb_addr(pnum, 0)).map_err(|e| {
            let e = UbiError::from(e);
            self.err(format_args!(
                "error {} while checking if PEB {} is bad",
                -e.errno(),
                pnum
            ));
            e
        })
    }

    /// `ubi_io_mark_bad()`.
    pub fn io_mark_bad(&self, pnum: u32) -> Result<(), UbiError> {
        if self.ro_mode {
            self.err(format_args!("read-only mode"));
            return Err(UbiError::ReadOnly);
        }
        if !self.bad_allowed {
            return Ok(());
        }
        self.mtd.block_markbad(self.peb_addr(pnum, 0)).map_err(|e| {
            let e = UbiError::from(e);
            self.err(format_args!(
                "cannot mark PEB {} bad, error {}",
                pnum,
                -e.errno()
            ));
            e
        })
    }

    /// `validate_ec_hdr()`.
    fn validate_ec_hdr(&self, h: &EcHdr) -> bool {
        let ok = if h.version != UBI_VERSION {
            self.err(format_args!(
                "node with incompatible UBI version found: this UBI version is {}, image version is {}",
                UBI_VERSION, h.version
            ));
            false
        } else if h.vid_hdr_offset != self.vid_hdr_offset {
            self.err(format_args!(
                "bad VID header offset {}, expected {}",
                h.vid_hdr_offset, self.vid_hdr_offset
            ));
            false
        } else if h.data_offset != self.leb_start {
            self.err(format_args!(
                "bad data offset {}, expected {}",
                h.data_offset, self.leb_start
            ));
            false
        } else if h.ec as i64 > UBI_MAX_ERASECOUNTER || (h.ec as i64) < 0 {
            self.err(format_args!("bad erase counter {}", h.ec as i64));
            false
        } else {
            true
        };
        if !ok {
            self.err(format_args!("bad EC header"));
        }
        ok
    }

    /// `ubi_io_read_ec_hdr()`. A header that passes its CRC but not
    /// validation is [`UbiError::Invalid`].
    pub fn io_read_ec_hdr(&self, pnum: u32, verbose: bool) -> Result<(HdrStatus, EcHdr), UbiError> {
        let mut buf = [0u8; UBI_EC_HDR_SIZE];
        let (read_err, ecc) = match self.io_read(&mut buf, pnum, 0) {
            Ok(b) => (b, false),
            Err(UbiError::BadMsg) => (true, true),
            Err(e) => return Err(e),
        };
        let h = EcHdr::parse(&buf);
        let st = self.classify(
            &buf,
            h.magic,
            UBI_EC_HDR_MAGIC,
            h.hdr_crc,
            UBI_EC_HDR_SIZE_CRC,
            read_err,
            ecc,
            pnum,
            verbose,
            "EC",
        );
        if let Some(st) = st {
            return Ok((st, h));
        }
        if !self.validate_ec_hdr(&h) {
            self.err(format_args!("validation failed for PEB {pnum}"));
            return Err(UbiError::Invalid);
        }
        Ok((
            if read_err {
                HdrStatus::Bitflips
            } else {
                HdrStatus::Ok
            },
            h,
        ))
    }

    /// The magic, 0xFF and CRC checks shared by the two header
    /// readers. `None` means the header is intact.
    #[allow(clippy::too_many_arguments)]
    fn classify(
        &self,
        hdr: &[u8],
        magic: u32,
        want_magic: u32,
        hdr_crc: u32,
        crc_len: usize,
        read_err: bool,
        ecc: bool,
        pnum: u32,
        verbose: bool,
        what: &str,
    ) -> Option<HdrStatus> {
        if magic != want_magic {
            if ecc {
                return Some(HdrStatus::BadHdrEbadmsg);
            }
            if check_pattern(hdr, 0xFF) {
                if verbose {
                    self.warn(format_args!(
                        "no {what} header found at PEB {pnum}, only 0xFF bytes"
                    ));
                }
                return Some(if read_err {
                    HdrStatus::FfBitflips
                } else {
                    HdrStatus::Ff
                });
            }
            if verbose {
                self.warn(format_args!(
                    "bad magic number at PEB {pnum}: {magic:08x} instead of {want_magic:08x}"
                ));
            }
            return Some(HdrStatus::BadHdr);
        }
        let crc = crc32(UBI_CRC32_INIT, &hdr[..crc_len]);
        if crc != hdr_crc {
            if verbose {
                self.warn(format_args!(
                    "bad {what} header CRC at PEB {pnum}, calculated {crc:#08x}, read {hdr_crc:#08x}"
                ));
            }
            return Some(if read_err {
                HdrStatus::BadHdrEbadmsg
            } else {
                HdrStatus::BadHdr
            });
        }
        None
    }

    /// `ubi_io_write_ec_hdr()`: write an EC header with erase counter
    /// `ec` to PEB `pnum`.
    pub fn io_write_ec_hdr(&self, pnum: u32, ec: u64) -> Result<(), UbiError> {
        let h = EcHdr {
            magic: UBI_EC_HDR_MAGIC,
            version: UBI_VERSION,
            ec,
            vid_hdr_offset: self.vid_hdr_offset,
            data_offset: self.leb_start,
            image_seq: self.image_seq,
            hdr_crc: 0,
        };
        let mut buf = vec![0xFFu8; self.ec_hdr_alsize as usize];
        h.encode(&mut buf[..UBI_EC_HDR_SIZE]);
        self.io_write(&buf, pnum, 0)
    }

    /// `validate_vid_hdr()`.
    pub fn validate_vid_hdr(&self, h: &VidHdr) -> bool {
        let vol_id = h.vol_id as i32;
        let lnum = h.lnum as i32;
        let data_size = h.data_size as i32;
        let used_ebs = h.used_ebs as i32;
        let data_pad = h.data_pad as i32;
        let leb_size = self.leb_size as i32;
        let usable = leb_size - data_pad;
        let int_start = UBI_INTERNAL_VOL_START as i32;
        let bad = |why: &str| {
            self.err(format_args!("{why}"));
            self.err(format_args!("bad VID header"));
            false
        };
        if h.copy_flag > 1 {
            return bad("bad copy_flag");
        }
        if vol_id < 0 || lnum < 0 || data_size < 0 || used_ebs < 0 || data_pad < 0 {
            return bad("negative values");
        }
        if vol_id >= UBI_MAX_VOLUMES as i32 && vol_id < int_start {
            return bad("bad vol_id");
        }
        if vol_id < int_start && h.compat != 0 {
            return bad("bad compat");
        }
        if vol_id >= int_start
            && !matches!(
                h.compat,
                UBI_COMPAT_DELETE | UBI_COMPAT_RO | UBI_COMPAT_PRESERVE | UBI_COMPAT_REJECT
            )
        {
            return bad("bad compat");
        }
        if h.vol_type != UBI_VID_DYNAMIC && h.vol_type != UBI_VID_STATIC {
            return bad("bad vol_type");
        }
        if data_pad >= leb_size / 2 {
            return bad("bad data_pad");
        }
        if data_size > leb_size {
            return bad("bad data_size");
        }
        if h.vol_type == UBI_VID_STATIC {
            if used_ebs == 0 {
                return bad("zero used_ebs");
            }
            if data_size == 0 {
                return bad("zero data_size");
            }
            if lnum < used_ebs - 1 {
                if data_size != usable {
                    return bad("bad data_size");
                }
            } else if lnum > used_ebs - 1 {
                return bad("too high lnum");
            }
        } else {
            if h.copy_flag == 0 {
                if h.data_crc != 0 {
                    return bad("non-zero data CRC");
                }
                if data_size != 0 {
                    return bad("non-zero data_size");
                }
            } else if data_size == 0 {
                return bad("zero data_size of copy");
            }
            if used_ebs != 0 {
                return bad("bad used_ebs");
            }
        }
        true
    }

    /// `ubi_io_read_vid_hdr()`.
    pub fn io_read_vid_hdr(
        &self,
        pnum: u32,
        verbose: bool,
    ) -> Result<(HdrStatus, VidHdr), UbiError> {
        let shift = self.vid_hdr_shift as usize;
        let mut buf = vec![0u8; shift + UBI_VID_HDR_SIZE];
        let (read_err, ecc) = match self.io_read(&mut buf, pnum, self.vid_hdr_aloffset) {
            Ok(b) => (b, false),
            Err(UbiError::BadMsg) => (true, true),
            Err(e) => return Err(e),
        };
        let hdr = &buf[shift..];
        let h = VidHdr::parse(hdr);
        let st = self.classify(
            hdr,
            h.magic,
            UBI_VID_HDR_MAGIC,
            h.hdr_crc,
            UBI_VID_HDR_SIZE_CRC,
            read_err,
            ecc,
            pnum,
            verbose,
            "VID",
        );
        if let Some(st) = st {
            return Ok((st, h));
        }
        if !self.validate_vid_hdr(&h) {
            self.err(format_args!("validation failed for PEB {pnum}"));
            return Err(UbiError::Invalid);
        }
        Ok((
            if read_err {
                HdrStatus::Bitflips
            } else {
                HdrStatus::Ok
            },
            h,
        ))
    }

    /// `ubi_io_write_vid_hdr()`: write `h` (magic, version and CRC
    /// filled in here) to PEB `pnum`.
    pub fn io_write_vid_hdr(&self, pnum: u32, h: &VidHdr) -> Result<(), UbiError> {
        let shift = self.vid_hdr_shift as usize;
        let mut buf = vec![0xFFu8; self.vid_hdr_alsize as usize];
        h.encode(&mut buf[shift..shift + UBI_VID_HDR_SIZE]);
        self.io_write(&buf, pnum, self.vid_hdr_aloffset)
    }
}
