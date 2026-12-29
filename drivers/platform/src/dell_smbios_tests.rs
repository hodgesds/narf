// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The dell-smbios token layer: the 0xDA table parse, duplicate zeroing,
//! the class bitmap, the errno mapping, the OEM-string gate, and the token
//! calls' buffers against a fake backend.

use alloc::vec;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;

/// One 0xDA structure: header, cmdIOAddress 0xb2, cmdIOCode 0x80,
/// `supported`, then `tokens` and the terminator.
pub(crate) fn da_table(supported: u32, tokens: &[(u16, u16, u16)]) -> Vec<u8> {
    let len = DA_TOKENS_OFFSET + TOKEN_LEN * (tokens.len() + 1);
    let mut b = vec![0xda, len as u8, 0x00, 0xda, 0xb2, 0x00, 0x80];
    b.extend_from_slice(&supported.to_le_bytes());
    for &(id, loc, val) in tokens {
        for w in [id, loc, val] {
            b.extend_from_slice(&w.to_le_bytes());
        }
    }
    b.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
    b
}

fn smoke_dell_smbios_da_table_parse() -> TestResult {
    let mut t = TokenTable::default();
    // Shorter than header + one entry: ignored.
    t.parse_da(&da_table(0xffff_ffff, &[])[..16]);
    if t != TokenTable::default() {
        return TestResult::Fail("a 0xDA structure under 17 bytes must be ignored");
    }
    // Only the terminator: no tokens, but supportedCmds is taken.
    t.parse_da(&da_table(0x0002_0003, &[]));
    if !t.tokens.is_empty() || t.supported_cmds != 0x0002_0003 {
        return TestResult::Fail("terminator-only table");
    }
    t.parse_da(&da_table(
        0x0002_0003,
        &[(0x0341, 0x0101, 0x0001), (0x0349, 0x0202, 0x0000)],
    ));
    // A second table appends; its supportedCmds wins; a duplicate id.
    t.parse_da(&da_table(0x0000_0001, &[(0x0341, 0x0303, 0x0009)]));
    if t.tokens.len() != 3 || t.supported_cmds != 1 {
        return TestResult::Fail("tokens appended across 0xDA structures");
    }
    t.zero_duplicates();
    let want = [
        Token {
            id: 0x0341,
            location: 0x0101,
            value: 1,
        },
        Token {
            id: 0x0349,
            location: 0x0202,
            value: 0,
        },
        Token {
            id: 0,
            location: 0x0303,
            value: 9,
        },
    ];
    if t.tokens != want {
        return TestResult::Fail("zero_duplicates keeps the first, zeroes later ids");
    }
    if t.find(0x0341).map(|t| t.location) != Some(0x0101) || t.find(0x0342).is_some() {
        return TestResult::Fail("dell_smbios_find_token");
    }
    t.supported_cmds = (1 << 0) | (1 << 17) | (1 << 30);
    let classes = [(0, true), (1, false), (17, true), (30, true), (31, false)];
    if classes
        .iter()
        .any(|&(c, want)| t.class_is_supported(c) != want)
    {
        return TestResult::Fail("dell_smbios_class_is_supported");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/dell_smbios",
    smoke_dell_smbios_da_table_parse
);

fn smoke_dell_smbios_error_and_oem_gate() -> TestResult {
    let cases = [
        (0, Ok(())),
        (0xffff_ffff, Err(EIO)),
        (0xffff_fffe, Err(ENXIO)),
        (1, Err(EINVAL)),
        (0xffff_fffd, Err(EINVAL)),
    ];
    if cases.iter().any(|&(v, want)| smbios_error(v) != want) {
        return TestResult::Fail("dell_smbios_error");
    }
    let yes: [&[u8]; 2] = [b"Dell System", b"1[0A3B]"];
    let alien: [&[u8]; 1] = [b"Alienware"];
    // dmi_find_device compares the whole string.
    let no: [&[u8]; 3] = [b"Dell System ", b"www.dell.com/support", b"Dell"];
    if !is_dell_oem(yes.into_iter())
        || !is_dell_oem(alien.into_iter())
        || is_dell_oem(no.into_iter())
    {
        return TestResult::Fail("OEM-string gate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/dell_smbios",
    smoke_dell_smbios_error_and_oem_gate
);

/// A backend that records each calling buffer and answers from a closure.
pub(crate) struct FakeBackend {
    pub log: IrqSafeSpinLock<Vec<[u8; 36]>>,
    pub answer: fn(&DellSmbiosCmd) -> Result<[u32; 4], i32>,
}

impl SmbiosBackend for FakeBackend {
    fn call(&self, cmd: &DellSmbiosCmd) -> Result<[u32; 4], i32> {
        self.log.lock().push(cmd.encode());
        (self.answer)(cmd)
    }
}

/// A calling buffer as the firmware sees it.
pub(crate) fn buffer(class: u16, select: u16, input: [u32; 4]) -> [u8; 36] {
    let mut c = DellSmbiosCmd::new(class, select);
    c.input = input;
    c.encode()
}

fn smoke_dell_smbios_token_calls() -> TestResult {
    let mut t = TokenTable::default();
    t.parse_da(&da_table(3, &[(0x0346, 0x0408, 0x0005)]));
    let backend = Arc::new(FakeBackend {
        log: IrqSafeSpinLock::new(Vec::new()),
        answer: |cmd| match cmd.class {
            CLASS_TOKEN_READ => Ok([0, 5, 0, 0]),
            _ => Ok([0xffff_fffe, 0, 0, 0]),
        },
    });
    let s = DellSmbios::new(t, backend.clone());
    // A read: input[0] the location, input[1] the given value.
    match s.send_request_for_tokenid(CLASS_TOKEN_READ, SELECT_TOKEN_STD, 0x0346, 0) {
        Ok([0, 5, 0, 0]) => {}
        _ => return TestResult::Fail("token read output"),
    }
    // A USE_TVAL write carries the token's own value; output[0] -2 is ENXIO.
    if s.set_std_token_value(0x0346, USE_TVAL) != Err(ENXIO) {
        return TestResult::Fail("write status through dell_smbios_error");
    }
    // An unknown token never reaches the firmware.
    if s.set_std_token_value(0x0999, 1) != Err(ENODEV) {
        return TestResult::Fail("unknown token must be ENODEV");
    }
    let log = backend.log.lock().clone();
    let want = [
        buffer(CLASS_TOKEN_READ, SELECT_TOKEN_STD, [0x0408, 0, 0, 0]),
        buffer(CLASS_TOKEN_WRITE, SELECT_TOKEN_STD, [0x0408, 5, 0, 0]),
    ];
    if log != want {
        return TestResult::Fail("calling buffers: class/select/location/value");
    }
    // The transport's own errno passes through.
    let down = DellSmbios::new(
        TokenTable::default(),
        Arc::new(FakeBackend {
            log: IrqSafeSpinLock::new(Vec::new()),
            answer: |_| Err(ENODEV),
        }),
    );
    if down.send_request(17, 11, [0; 4]) != Err(ENODEV) {
        return TestResult::Fail("transport errno");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/dell_smbios",
    smoke_dell_smbios_token_calls
);
