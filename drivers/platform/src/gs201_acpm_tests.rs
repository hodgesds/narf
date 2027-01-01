// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture smokes: ACPM census against a panther-shaped
//! tree and the seam's refusal order against a mock
//! transport. Nothing here sends to hardware.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_firmware_fdt::pci::tests::{build_rooted, TreeNode};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

/// Panther-shaped ACPM tree: IPC block, core, two MFD
/// buses, clock/DVFS/TMU channel consumers.
fn panther_tree() -> Vec<u8> {
    let two = be(&[2]);
    let one = be(&[1]);
    let ipc_reg = be(&[
        0,
        0x1821_0000,
        0x1000,
        0,
        0x1850_0000,
        0x4_8000,
        0,
        0x1802_048c,
        0x14,
    ]);
    let ipc_irq = be(&[0, 0x4e, 4]);
    let ipc_chan = be(&[12]);
    let initdata = be(&[0xa000]);
    let fvmap = be(&[0x31000]);
    let dump_base = be(&[0x1850_5000]);
    let dump_size = be(&[0x43000]);
    let core_reg = be(&[0, 0x1804_0000, 0x1000]);
    let core_chan = be(&[4]);
    let bus0_phandle = be(&[0x2d1]);
    let bus1_phandle = be(&[0x2d2]);
    let clk_chan = be(&[0]);
    let dvfs_chan = be(&[1]);
    let tmu_chan = be(&[9]);
    build_rooted(
        &[("#address-cells", &two[..]), ("#size-cells", &one[..])],
        &[
            TreeNode {
                name: "acpm_ipc",
                props: &[
                    ("compatible", b"google,gs-acpm-ipc\0"),
                    ("reg", &ipc_reg[..]),
                    ("interrupts", &ipc_irq[..]),
                    ("acpm-ipc-channel", &ipc_chan[..]),
                    ("initdata-base", &initdata[..]),
                    ("fvmap_addr", &fvmap[..]),
                    ("dump-base", &dump_base[..]),
                    ("dump-size", &dump_size[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "acpm",
                props: &[
                    ("compatible", b"google,gs-acpm\0"),
                    ("reg", &core_reg[..]),
                    ("acpm-ipc-channel", &core_chan[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "acpm_mfd_bus@18100000",
                props: &[
                    ("compatible", b"google,i2c-acpm\0"),
                    ("status", b"okay\0"),
                    ("phandle", &bus0_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "acpm_mfd_bus@18110000",
                props: &[
                    ("compatible", b"google,i2c-acpm\0"),
                    ("status", b"okay\0"),
                    ("phandle", &bus1_phandle[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "clock-controller@1e080000",
                props: &[
                    ("compatible", b"samsung,gs201-clock\0"),
                    ("acpm-ipc-channel", &clk_chan[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "exynos-dm@17000000",
                props: &[
                    ("compatible", b"samsung,exynos-dvfs-manager\0"),
                    ("acpm-ipc-channel", &dvfs_chan[..]),
                ],
                children: &[],
            },
            TreeNode {
                name: "acpm_tmu",
                props: &[("acpm-ipc-channel", &tmu_chan[..])],
                children: &[],
            },
        ],
    )
}

fn smoke_gs201_acpm_census() -> TestResult {
    let census = census_dt(&panther_tree());
    if census.validate().is_err() {
        return TestResult::Fail("panther census validates");
    }
    let Some(ipc) = &census.ipc else {
        return TestResult::Fail("ipc node found");
    };
    if ipc.regs.len() != 3
        || ipc.regs[0] != (0x1821_0000, 0x1000)
        || ipc.regs[2] != (0x1802_048c, 0x14)
        || ipc.channel != Some(12)
        || ipc.interrupt_cells != vec![0, 0x4e, 4]
        || ipc.initdata_base != Some(0xa000)
        || ipc.fvmap_addr != Some(0x31000)
        || ipc.dump != Some((0x1850_5000, 0x43000))
    {
        return TestResult::Fail("ipc fields");
    }
    if census.mfd_buses.len() != 2
        || !census.mfd_buses.iter().all(|bus| bus.enabled)
        || census.mfd_buses[0].phandle != Some(0x2d1)
    {
        return TestResult::Fail("mfd buses");
    }
    for channel in [0u32, 1, 4, 9, 12] {
        if !census.known_channel(channel) {
            return TestResult::Fail("known channels");
        }
    }
    if census.known_channel(7) {
        return TestResult::Fail("unknown channel stays unknown");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/gs201_acpm", smoke_gs201_acpm_census);

#[derive(Debug)]
struct Mock {
    calls: IrqSafeSpinLock<Vec<(u32, Vec<u32>)>>,
}

impl Default for Mock {
    fn default() -> Self {
        Self {
            calls: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl AcpmTransport for Arc<Mock> {
    fn transact(&self, channel: u32, message: &AcpmMessage) -> Result<AcpmResponse, AcpmError> {
        self.calls.lock().push((channel, message.words.clone()));
        Ok(AcpmResponse {
            words: vec![0xa5a5],
        })
    }
}

fn smoke_gs201_acpm_refusal_order() -> TestResult {
    let census = census_dt(&panther_tree());
    let message = AcpmMessage { words: vec![1, 2] };
    // Encoding unproven: transport never consulted, even
    // for a known channel with a working mock installed.
    let mock = Arc::new(Mock::default());
    let seam = AcpmSeam::new(census.clone(), Some(mock.clone()), false);
    if seam.send(1, &message) != Err(AcpmError::EncodingUnproven) || !mock.calls.lock().is_empty() {
        return TestResult::Fail("unproven encoding refuses first");
    }
    // Proven + unknown channel: still refused pre-transport.
    let seam = AcpmSeam::new(census.clone(), Some(mock.clone()), true);
    if seam.send(7, &message) != Err(AcpmError::UnknownChannel) || !mock.calls.lock().is_empty() {
        return TestResult::Fail("unknown channel refuses");
    }
    // Proven + known channel: exactly one mock call.
    match seam.send(1, &message) {
        Ok(response) if response.words == vec![0xa5a5] => {}
        _ => return TestResult::Fail("known channel reaches mock"),
    }
    if mock.calls.lock().as_slice() != [(1, vec![1, 2])] {
        return TestResult::Fail("mock saw the message once");
    }
    // Proven but no transport: the production default.
    let seam = AcpmSeam::<NoTransport>::new(census, None, true);
    if seam.send(1, &message) != Err(AcpmError::NoTransport) {
        return TestResult::Fail("no transport refuses");
    }
    if NoTransport.transact(1, &message) != Err(AcpmError::NoTransport) {
        return TestResult::Fail("NoTransport refuses");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_acpm",
    smoke_gs201_acpm_refusal_order
);

fn smoke_gs201_acpm_census_refusals() -> TestResult {
    // Consumers without an IPC block.
    let mut census = AcpmCensus::default();
    census.channels.push(ChannelUse {
        path: String::from("/acpm_tmu"),
        compatible: None,
        channel: 9,
    });
    if census.validate() != Err(CensusError::NoIpcNode) {
        return TestResult::Fail("consumers need ipc block");
    }
    // Duplicate channel.
    census.ipc = Some(IpcNode::default());
    census.channels.push(ChannelUse {
        path: String::from("/other"),
        compatible: None,
        channel: 9,
    });
    if census.validate() != Err(CensusError::DuplicateChannel { channel: 9 }) {
        return TestResult::Fail("duplicate channel refuses");
    }
    // Empty census is valid and routes nothing.
    let empty = AcpmCensus::default();
    if empty.validate().is_err() || empty.known_channel(0) {
        return TestResult::Fail("empty census valid, routes nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/gs201_acpm",
    smoke_gs201_acpm_census_refusals
);
