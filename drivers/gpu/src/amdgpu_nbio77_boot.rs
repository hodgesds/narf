//! NBIO7.7 startup: BAR byte offsets, PCIe indirect byte addresses, and
//! RSMU byte addresses are distinct. Regular register IDs are DWORDs until
//! the access boundary, exactly as amdgpu_device_{rreg,wreg} converts them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Layout {
    pub aperture: u32,
    pub pcie: u32,
    pub port: u32,
    /// SOC15_REG_OFFSET(NBIO, 0, regGDC0_BIF_CSDMA_DOORBELL_RANGE), DWORDs.
    pub sdma: u32,
    pub common_base: u32,
}
/// Only raw BAR access is abstracted, so fixtures exercise the real selector
/// conversion and INDEX/DATA transactions rather than bypassing transport.
pub(crate) trait Io {
    fn len(&self) -> u64;
    fn read(&mut self, bytes: u32) -> Result<u32, ()>;
    fn write(&mut self, bytes: u32, value: u32) -> Result<(), ()>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    Bar,
    Pcie,
    Rsmu,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Address,
    Access,
    DeviceGone,
    Readback {
        mask: u32,
        expected: u32,
        observed: u32,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub phase: &'static str,
    pub space: Space,
    /// Byte address in `space`, not a DWORD ID or CPU pointer.
    pub address: u32,
    pub failure: Failure,
}
#[derive(Clone, Copy)]
struct Access {
    phase: &'static str,
    space: Space,
    address: u32,
}
impl Access {
    fn error(self, failure: Failure) -> Error {
        Error {
            phase: self.phase,
            space: self.space,
            address: self.address,
            failure,
        }
    }
    fn load(self, io: &mut impl Io, bar: u32) -> Result<u32, Error> {
        match io.read(bar).map_err(|_| self.error(Failure::Access))? {
            u32::MAX => Err(self.error(Failure::DeviceGone)),
            value => Ok(value),
        }
    }
    fn store(self, io: &mut impl Io, bar: u32, value: u32) -> Result<(), Error> {
        io.write(bar, value)
            .map_err(|_| self.error(Failure::Access))
    }
    fn verify(self, observed: u32, mask: u32, expected: u32) -> Result<(), Error> {
        if observed & mask == expected & mask {
            return Ok(());
        }
        Err(self.error(Failure::Readback {
            mask,
            expected,
            observed,
        }))
    }
}
fn target(l: Layout, phase: &'static str, relative: u32) -> Result<Access, Error> {
    let access = Access {
        phase,
        space: Space::Pcie,
        address: relative,
    };
    let address = l
        .common_base
        .checked_add(relative)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| access.error(Failure::Address))?;
    Ok(Access { address, ..access })
}
/// Linux amdgpu_device_rreg: direct BAR when in range, otherwise
/// amdgpu_device_indirect_rreg through NBIO segment0 PCIE_INDEX2/DATA2.
fn reg_read(io: &mut impl Io, l: Layout, mut at: Access) -> Result<u32, Error> {
    if u64::from(at.address) + 4 <= io.len() {
        at.space = Space::Bar;
        return at.load(io, at.address);
    }
    at.store(io, l.pcie + 0x0e * 4, at.address)?;
    at.load(io, l.pcie + 0x0e * 4)?; // post index write
    at.load(io, l.pcie + 0x0f * 4)
}
fn reg_write(io: &mut impl Io, l: Layout, mut at: Access, value: u32) -> Result<(), Error> {
    if u64::from(at.address) + 4 <= io.len() {
        at.space = Space::Bar;
        return at.store(io, at.address, value);
    }
    at.store(io, l.pcie + 0x0e * 4, at.address)?;
    at.load(io, l.pcie + 0x0e * 4)?;
    at.store(io, l.pcie + 0x0f * 4, value)?;
    at.load(io, l.pcie + 0x0f * 4)?; // post data write
    Ok(())
}
fn reg_change(io: &mut impl Io, l: Layout, at: Access, mask: u32, value: u32) -> Result<(), Error> {
    let old = reg_read(io, l, at)?;
    let wanted = (old & !mask) | (value & mask);
    if wanted != old {
        reg_write(io, l, at, wanted)?;
    }
    at.verify(reg_read(io, l, at)?, mask, wanted)
}
fn bar_write(io: &mut impl Io, phase: &'static str, address: u32, value: u32) -> Result<(), Error> {
    let at = Access {
        phase,
        space: Space::Bar,
        address,
    };
    at.store(io, address, value)?;
    at.verify(at.load(io, address)?, u32::MAX, value)
}
fn bar_change(
    io: &mut impl Io,
    phase: &'static str,
    address: u32,
    mask: u32,
    value: u32,
) -> Result<(), Error> {
    let at = Access {
        phase,
        space: Space::Bar,
        address,
    };
    let old = at.load(io, address)?;
    at.store(io, address, (old & !mask) | (value & mask))?;
    at.verify(at.load(io, address)?, mask, value)
}
/// A field of a BAR register, without a readback: for settings whose loss only
/// costs power. Nothing is written if it already holds.
pub(crate) fn set_bits(
    io: &mut impl Io,
    phase: &'static str,
    address: u32,
    mask: u32,
    value: u32,
) -> Result<(), Error> {
    let at = Access {
        phase,
        space: Space::Bar,
        address,
    };
    let old = at.load(io, address)?;
    let new = (old & !mask) | (value & mask);
    if new != old {
        at.store(io, address, new)?;
    }
    Ok(())
}
/// `nbio_v7_7_update_medium_grain_clock_gating` if `clocks`, then
/// `nbio_v7_7_update_medium_grain_light_sleep` if `memories`.
pub(crate) fn set_clock_gating(
    io: &mut impl Io,
    l: Layout,
    clocks: bool,
    memories: bool,
    gate: bool,
) -> Result<(), Error> {
    crate::amdgpu_smn::with_latch(|| {
        for (wanted, phase, register, mask) in [
            // regBIF0_CPM_CONTROL: LCLK_DYN, TXCLK_DYN, TXCLK_LCNT, TXCLK_REGS,
            // TXCLK_PRBS and REFCLK_REGS_GATE_ENABLE.
            (clocks, "clock-gating", 0x420118, 0x1e3),
            // regBIF0_PCIE_CNTL2: SLV_MEM_LS_EN.
            (memories, "slave-light-sleep", 0x42001c, 1 << 16),
            // regBIF0_PCIE_TX_POWER_CTRL_1: MST and REPLAY_MEM_LS_EN.
            (memories, "master-light-sleep", 0x420187, 9),
        ] {
            if !wanted {
                continue;
            }
            let at = target(l, phase, register)?;
            let old = reg_read(io, l, at)?;
            let new = if gate { old | mask } else { old & !mask };
            if new != old {
                reg_write(io, l, at, new)?;
            }
        }
        Ok(())
    })
}
pub(crate) fn initialize_common(io: &mut impl Io, l: Layout) -> Result<(), Error> {
    // The shared PCIe latch protects the complete read/modify/write sequence.
    // No await or recursively locking SMN helper is called from this closure.
    crate::amdgpu_smn::with_latch(|| {
        reg_change(
            io,
            l,
            target(l, "request-policy", 0x4201c6)?,
            0x38000000,
            0x18000000,
        )?;
        reg_change(io, l, target(l, "epf5-strap", 0xd284)?, 1 << 23, 0)?;
        // soc21_common_hw_init: both HDP remaps, global doorbell aperture.
        bar_write(io, "hdp-memory-remap", l.aperture + 0x12d * 4, 0x7f000)?;
        bar_write(io, "hdp-register-remap", l.aperture + 0x12e * 4, 0x7f004)?;
        bar_change(io, "doorbell-aperture", l.aperture + 0xc0 * 4, 1, 1)
    })
}
/// IH hw_init follows GMC. Polled delivery owns no host dummy page, so use
/// explicit dummy-read override/disable and clear host nonsnoop policy.
pub(crate) fn prepare_ih(io: &mut impl Io, l: Layout) -> Result<(), Error> {
    crate::amdgpu_smn::with_latch(|| reg_change(io, l, target(l, "ih-control", 0x8e11)?, 0xb, 1))
}
/// `nbio_v7_7_enable_doorbell_selfring_aperture(true)`, for the doorbell BAR
/// at `bus`.
pub(crate) fn enable_selfring(io: &mut impl Io, l: Layout, bus: u64) -> Result<(), Error> {
    bar_write(io, "selfring-low", l.aperture + 0xf4 * 4, bus as u32)?;
    bar_write(
        io,
        "selfring-high",
        l.aperture + 0xf3 * 4,
        (bus >> 32) as u32,
    )?;
    bar_write(io, "selfring-enable", l.aperture + 0xf5 * 4, 3)
}
/// `soc21_common_hw_fini`: the doorbell aperture off, then the self-ring one.
/// The second is written even if the first did not answer.
pub(crate) fn disable_doorbells(io: &mut impl Io, l: Layout) -> Result<(), Error> {
    let global = bar_change(io, "doorbell-aperture", l.aperture + 0xc0 * 4, 1, 0);
    global.and(bar_write(io, "selfring-enable", l.aperture + 0xf5 * 4, 0))
}
pub(crate) fn initialize(io: &mut impl Io, l: Layout, bus: u64) -> Result<(), Error> {
    crate::amdgpu_smn::with_latch(|| {
        enable_selfring(io, l, bus)?;
        let at = Access {
            phase: "sdma-range",
            space: Space::Rsmu,
            address: l.sdma,
        };
        // amdgpu_device_pcie_port_{rreg,wreg}: the selector is reg * 4.
        let address = l
            .sdma
            .checked_mul(4)
            .ok_or_else(|| at.error(Failure::Address))?;
        let at = Access { address, ..at };
        let previous = at.load(io, l.port)?;
        let result = (|| {
            at.store(io, l.port, address)?;
            at.load(io, l.port)?;
            let old = at.load(io, l.port + 4)?;
            let wanted = (old & !0x00ff0ffc) | (0x200 << 2) | (20 << 16);
            at.store(io, l.port + 4, wanted)?;
            at.verify(at.load(io, l.port + 4)?, 0x00ff0ffc, wanted)
        })();
        // Restore the selector even when the DATA access/readback failed.
        let restore = at
            .store(io, l.port, previous)
            .and_then(|()| at.verify(at.load(io, l.port)?, u32::MAX, previous));
        result?;
        restore
    })
}
#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::{collections::BTreeMap, vec::Vec};
    use narf_kernel_test::{kernel_test_in, TestResult};
    struct Fake {
        direct: BTreeMap<u32, u32>,
        targets: BTreeMap<u32, u32>,
        pcie: u32,
        port: u32,
        writes: Vec<(u32, u32)>,
        refused: bool,
        gone: Option<u32>,
    }
    impl Io for Fake {
        fn len(&self) -> u64 {
            0x80000
        }
        fn read(&mut self, at: u32) -> Result<u32, ()> {
            match at {
                0x38 => Ok(self.pcie),
                0x3c if self.gone == Some(self.pcie) => Ok(u32::MAX),
                0x3c => Ok(*self.targets.get(&self.pcie).unwrap_or(&0)),
                0x50 => Ok(self.port),
                0x54 => Ok(*self.targets.get(&self.port).unwrap_or(&0)),
                _ => Ok(*self.direct.get(&at).unwrap_or(&0)),
            }
        }
        fn write(&mut self, at: u32, value: u32) -> Result<(), ()> {
            assert!(
                at < 0x80000 && at != 0 && at != 4,
                "MM_INDEX or high BAR access"
            );
            self.writes.push((at, value));
            match at {
                0x38 => self.pcie = value,
                0x3c => {
                    self.targets.insert(self.pcie, value);
                }
                0x50 => self.port = value,
                0x54 if self.refused => return Err(()),
                0x54 => {
                    self.targets.insert(self.port, value);
                }
                _ => {
                    self.direct.insert(at, value);
                }
            }
            Ok(())
        }
    }
    fn layout() -> Layout {
        Layout {
            aperture: 0x3480,
            pcie: 0,
            port: 0x50,
            sdma: 0x500efb,
            common_base: 0x4040000,
        }
    }
    fn fixture() -> Fake {
        Fake {
            direct: BTreeMap::new(),
            targets: BTreeMap::from([(0x01403bec, 0xa5000003)]),
            pcie: 0x321,
            port: 0x123,
            writes: Vec::new(),
            refused: false,
            gone: None,
        }
    }
    fn nbio_common_uses_linux_pcie_byte_addresses() -> TestResult {
        let mut io = fixture();
        let l = layout();
        if initialize_common(&mut io, l).is_err()
            || prepare_ih(&mut io, l).is_err()
            || !io.writes.contains(&(0x38, 0x11180718))
            || !io.writes.contains(&(0x38, 0x10134a10))
            || !io.writes.contains(&(0x38, 0x10123844))
            || io.targets.get(&0x11180718) != Some(&0x18000000)
            || io.direct.get(&0x3934) != Some(&0x7f000)
            || io.direct.get(&0x3938) != Some(&0x7f004)
        {
            return TestResult::Fail("NBIO PCIe selector/target or HDP BAR address");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        nbio_common_uses_linux_pcie_byte_addresses
    );
    fn nbio_routes_sdma_through_rsmu_and_restores_selector() -> TestResult {
        let mut io = fixture();
        let l = layout();
        if initialize(&mut io, l, 0x23_00000000).is_err()
            || io.port != 0x123
            || !io.writes.contains(&(0x50, 0x01403bec))
            || io.targets.get(&0x01403bec) != Some(&0xa5140803)
            || io.direct.get(&(l.aperture + 0xf3 * 4)) != Some(&0x23)
        {
            return TestResult::Fail("NBIO SDMA byte address, range or selector restoration");
        }
        io.refused = true;
        if initialize(&mut io, l, 0x23_00000000).is_ok() || io.port != 0x123 {
            return TestResult::Fail("NBIO failed range write lost selector");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        nbio_routes_sdma_through_rsmu_and_restores_selector
    );
    /// The s0ix cycle: `soc21_common_hw_fini` closes the global aperture, then
    /// the self-ring one. `soc21_common_hw_init` and its late init open both.
    fn nbio_s0ix_cycle_closes_and_opens_the_doorbell_apertures() -> TestResult {
        let mut io = fixture();
        let l = layout();
        let (global, selfring) = (l.aperture + 0xc0 * 4, l.aperture + 0xf5 * 4);
        io.direct.insert(global, 0x50);
        if initialize_common(&mut io, l).is_err() || initialize(&mut io, l, 0x23_4000_0000).is_err()
        {
            return TestResult::Fail("the boot");
        }
        let before = io.direct.clone();
        io.writes.clear();
        if disable_doorbells(&mut io, l).is_err() || io.writes != [(global, 0x50), (selfring, 0)] {
            return TestResult::Fail("the apertures did not close in Linux's order");
        }
        if initialize_common(&mut io, l).is_err()
            || prepare_ih(&mut io, l).is_err()
            || enable_selfring(&mut io, l, 0x23_4000_0000).is_err()
            || io.direct != before
        {
            return TestResult::Fail("the apertures did not open as they were");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        nbio_s0ix_cycle_closes_and_opens_the_doorbell_apertures
    );
    fn nbio_failure_identifies_transport_and_stops_publication() -> TestResult {
        let mut io = fixture();
        io.gone = Some(0x11180718);
        let error = initialize_common(&mut io, layout());
        if error
            != Err(Error {
                phase: "request-policy",
                space: Space::Pcie,
                address: 0x11180718,
                failure: Failure::DeviceGone,
            })
            || io.writes.iter().any(|(at, _)| *at != 0x38)
        {
            return TestResult::Fail(
                "NBIO failure lost exact address/phase or continued initialization",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/phoenix-boot",
        nbio_failure_identifies_transport_and_stops_publication
    );
}
