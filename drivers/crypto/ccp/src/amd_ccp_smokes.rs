// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - include/linux/ccp.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/linux/ccp.h
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev.h (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev.h
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-dev-v5.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-dev-v5.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-ops.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-ops.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-xts.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-xts.c
//   Original authors: Gary R Hook, Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/sp-pci.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/sp-pci.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-16.

//! The register-map fake and smokes split out of `amd_ccp.rs` so the
//! module build of the driver carries no test code.

use super::*;

// ── FakeMmio for tests ────────────────────────────────────────────────

/// Simple MMIO mock backed by a register map.
///
/// - Writes are stored in `regs`.
/// - Reads of Q_INT_STATUS return `INT_COMPLETION` once (simulating
///   one command completing) then 0.
/// - All other reads return the stored value or 0.
pub mod test_support {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    #[derive(Debug, Default)]
    pub struct FakeMmio {
        pub regs: BTreeMap<u32, u32>,
        pub writes: Vec<(u32, u32)>,
        /// One-shot queue of INT_STATUS responses for each int_status offset.
        pub int_responses: BTreeMap<u32, alloc::collections::VecDeque<u32>>,
    }

    impl FakeMmio {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn set_reg(&mut self, off: u32, val: u32) {
            self.regs.insert(off, val);
        }
        /// Pre-queue a sequence of INT_STATUS reads for the given queue.
        pub fn queue_int_response(&mut self, queue_n: u32, val: u32) {
            let off = queue_reg(queue_n, Q_INT_STATUS);
            self.int_responses.entry(off).or_default().push_back(val);
        }
    }

    impl CcpMmio for FakeMmio {
        fn read(&mut self, off: u32) -> u32 {
            // Check if this is an int_status read with a queued response.
            if let Some(q) = self.int_responses.get_mut(&off) {
                if let Some(v) = q.pop_front() {
                    return v;
                }
            }
            self.regs.get(&off).copied().unwrap_or(0)
        }
        fn write(&mut self, off: u32, val: u32) {
            self.writes.push((off, val));
            self.regs.insert(off, val);
        }
    }
}

// ── Smokes ────────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Smoke 1: CCP v5 register offsets match Linux ccp-dev.h constants.
fn smoke_ccp_v5_register_offsets() -> TestResult {
    // Queue-stride matches CMD5_Q_STATUS_INCR = 0x1000
    if Q_STRIDE != 0x1000 {
        return TestResult::Fail("Q_STRIDE should be 0x1000");
    }
    // Q_CONTROL = CMD5_Q_CONTROL_BASE = 0x0000
    if Q_CONTROL != 0x0000 {
        return TestResult::Fail("Q_CONTROL offset should be 0x0000");
    }
    // Q_TAIL_LO = CMD5_Q_TAIL_LO_BASE = 0x0004
    if Q_TAIL_LO != 0x0004 {
        return TestResult::Fail("Q_TAIL_LO offset should be 0x0004");
    }
    // Q_HEAD_LO = CMD5_Q_HEAD_LO_BASE = 0x0008
    if Q_HEAD_LO != 0x0008 {
        return TestResult::Fail("Q_HEAD_LO offset should be 0x0008");
    }
    // Q_INT_STATUS = CMD5_Q_INTERRUPT_STATUS_BASE = 0x0010
    if Q_INT_STATUS != 0x0010 {
        return TestResult::Fail("Q_INT_STATUS offset should be 0x0010");
    }
    // Q_STATUS = CMD5_Q_STATUS_BASE = 0x0100
    if Q_STATUS != 0x0100 {
        return TestResult::Fail("Q_STATUS offset should be 0x0100");
    }
    // Queue 0 control register = 0x1000 * 1 + 0 = 0x1000
    if queue_reg(0, Q_CONTROL) != 0x1000 {
        return TestResult::Fail("queue 0 Q_CONTROL should be BAR2+0x1000");
    }
    // Queue 1 control register = 0x1000 * 2 = 0x2000
    if queue_reg(1, Q_CONTROL) != 0x2000 {
        return TestResult::Fail("queue 1 Q_CONTROL should be BAR2+0x2000");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_v5_register_offsets);

/// Smoke 2: Command descriptor layout (32 bytes; AES op encoding).
fn smoke_ccp_command_descriptor_layout() -> TestResult {
    // Descriptor must be exactly 32 bytes.
    if core::mem::size_of::<Desc>() != 32 {
        return TestResult::Fail("Desc must be 32 bytes");
    }
    // Build an AES-256-CBC encrypt descriptor and verify field encoding.
    let mut d = Desc::new();
    d.set_engine(ENGINE_AES);
    d.set_ioc(true);
    d.set_init(true);
    d.set_eom(true);
    let func = aes_function(AesKeySize::Aes256, AesMode::Cbc, AesAction::Encrypt);
    d.set_function(func);
    d.set_length(64);
    d.set_src(0xDEAD_BEEF_0000u64, MEMTYPE_SYSTEM);
    d.set_dst(0xDEAD_BEEF_0000u64, MEMTYPE_SYSTEM);
    d.set_key(0x1234_5678u64, MEMTYPE_SB);

    // Engine field lives at bits[23:20] of dw[0].
    if d.engine() != ENGINE_AES {
        return TestResult::Fail("engine field not encoded correctly");
    }
    // Function field should encode Aes256 in bits[14:13], CBC in bits[12:8], Encrypt in bit[7].
    let f = d.function();
    // type = Aes256 = 2 → bits[14:13] = 0b10
    if (f >> 13) & 0x3 != 2 {
        return TestResult::Fail("AES type (key size) bits wrong");
    }
    // mode = CBC = 1 → bits[12:8] = 0b00001
    if (f >> 8) & 0x1F != 1 {
        return TestResult::Fail("AES mode bits wrong");
    }
    // encrypt = 1 → bit[7]
    if (f >> 7) & 0x1 != 1 {
        return TestResult::Fail("AES encrypt bit wrong");
    }
    // Length.
    if d.length() != 64 {
        return TestResult::Fail("length field wrong");
    }
    // src_lo should be low 32 bits of 0xDEAD_BEEF_0000.
    if d.src_lo() != 0xBEEF_0000 {
        return TestResult::Fail("src_lo wrong");
    }
    // key_mem should be MEMTYPE_SB.
    if d.key_mem() != MEMTYPE_SB {
        return TestResult::Fail("key_mem should be MEMTYPE_SB");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_command_descriptor_layout);

/// Smoke 4: SHA-256 known-answer tests (RFC 6234 test vectors).
fn smoke_ccp_sha256_known_answer() -> TestResult {
    // Empty string: SHA-256("") =
    //   e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    let empty_expected: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];
    let got_empty = sha256_soft(b"");
    if got_empty != empty_expected {
        return TestResult::Fail("SHA-256 of empty string mismatch");
    }

    // "abc": ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    let abc_expected: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    let got_abc = sha256_soft(b"abc");
    if got_abc != abc_expected {
        return TestResult::Fail("SHA-256 of 'abc' mismatch");
    }

    // "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    // expected: 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1
    let abcd_msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let abcd_expected: [u8; 32] = [
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60,
        0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb,
        0x06, 0xc1,
    ];
    let got_abcd = sha256_soft(abcd_msg);
    if got_abcd != abcd_expected {
        return TestResult::Fail("SHA-256 of NIST multi-block test vector mismatch");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_sha256_known_answer);

/// Smoke 5: Queue head/tail wrap-around.
fn smoke_ccp_queue_wrap_around() -> TestResult {
    // Ring wraps at COMMANDS_PER_QUEUE = 16.
    // Start at 15, next should be 0.
    if ring_next(15) != 0 {
        return TestResult::Fail("ring_next(15) should wrap to 0");
    }
    if ring_next(0) != 1 {
        return TestResult::Fail("ring_next(0) should be 1");
    }

    // Simulate filling the whole ring and verify we cycle.
    use test_support::FakeMmio;
    let mut mmio = FakeMmio::new();
    // Pre-queue COMMANDS_PER_QUEUE completions.
    for _ in 0..COMMANDS_PER_QUEUE {
        mmio.queue_int_response(0, INT_COMPLETION);
    }

    let mut ring = [0u32; 128];
    let mut tail = 0u32;
    let mut desc = Desc::new();
    desc.set_engine(ENGINE_PASSTHRU);
    desc.set_function(passthru_function(0, 0));
    desc.set_eom(true);
    desc.set_length(32);
    desc.set_src(0x1000, MEMTYPE_SYSTEM);
    desc.set_dst(0x2000, MEMTYPE_SYSTEM);

    for i in 0..COMMANDS_PER_QUEUE {
        let res = submit_desc(
            &mut mmio,
            0,
            &desc,
            &mut CmdRing {
                buf: &mut ring,
                tail: &mut tail,
                phys: 0,
            },
        );
        if res.is_err() {
            return TestResult::Fail("submit_desc failed during wrap test");
        }
        let expected_next = (i + 1) % COMMANDS_PER_QUEUE;
        if tail != expected_next {
            return TestResult::Fail("tail wrap-around incorrect");
        }
    }
    // After 16 submits tail wraps back to 0.
    if tail != 0 {
        return TestResult::Fail("tail should be 0 after full ring wrap");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_queue_wrap_around);

/// Smoke 6: the PCI table is Linux's CCP v5 set from `sp_pci_table`;
/// PSP-only functions and the v3 CCP stay out.
fn smoke_ccp_pci_id_table() -> TestResult {
    let has = |d: u16| CCP_PCI_TABLE.iter().any(|&(v, id)| v == 0x1022 && id == d);
    for d in [0x1456, 0x1468, 0x1486, 0x15DF] {
        if !has(d) {
            return TestResult::Fail("PCI table missing a CCP v5 function");
        }
    }
    for d in [0x1537, 0x1649, 0x1134, 0x14CA, 0x15C7, 0x17E0] {
        if has(d) {
            return TestResult::Fail("PCI table lists a function with no CCP v5");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_pci_id_table);

/// Smoke 7: SHA function-field encoding.
fn smoke_ccp_sha_function_encoding() -> TestResult {
    // SHA-256 type = 3 → bits[13:10] of function word.
    let f256 = sha_function(ShaType::Sha256);
    if (f256 >> 10) & 0xF != 3 {
        return TestResult::Fail("SHA-256 type field should be 3");
    }
    // SHA-512 type = 5.
    let f512 = sha_function(ShaType::Sha512);
    if (f512 >> 10) & 0xF != 5 {
        return TestResult::Fail("SHA-512 type field should be 5");
    }
    // SHA-1 type = 1.
    let f1 = sha_function(ShaType::Sha1);
    if (f1 >> 10) & 0xF != 1 {
        return TestResult::Fail("SHA-1 type field should be 1");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_sha_function_encoding);

// ── New smokes 8-12: LSB allocator, RSA, ECC ─────────────────────────

/// Smoke 8: LSB allocator alloc + free round-trip.
fn smoke_ccp_lsb_alloc_free() -> TestResult {
    let mut pool = LsbPool::new();

    if pool.free_count() != LSB_TOTAL_SLOTS as u32 {
        return TestResult::Fail("LsbPool should start with all slots free");
    }

    let s0 = match pool.alloc() {
        Some(s) => s,
        None => return TestResult::Fail("first alloc should succeed"),
    };
    if s0 != 0 {
        return TestResult::Fail("first allocated slot should be 0");
    }
    if !pool.is_allocated(0) {
        return TestResult::Fail("slot 0 should report allocated after alloc");
    }
    if pool.free_count() != LSB_TOTAL_SLOTS as u32 - 1 {
        return TestResult::Fail("free_count should decrease by 1 after alloc");
    }

    let s1 = match pool.alloc() {
        Some(s) => s,
        None => return TestResult::Fail("second alloc should succeed"),
    };
    if s1 != 1 {
        return TestResult::Fail("second allocated slot should be 1");
    }

    pool.free(s0);
    if pool.is_allocated(0) {
        return TestResult::Fail("slot 0 should be free after free()");
    }

    let s0b = match pool.alloc() {
        Some(s) => s,
        None => return TestResult::Fail("re-alloc after free should succeed"),
    };
    if s0b != 0 {
        return TestResult::Fail("re-alloc should return previously freed slot 0");
    }

    let mut slots = alloc::vec![s0b, s1];
    for _ in 2..LSB_TOTAL_SLOTS {
        match pool.alloc() {
            Some(s) => slots.push(s),
            None => return TestResult::Fail("pool exhausted before all 128 slots allocated"),
        }
    }
    if pool.free_count() != 0 {
        return TestResult::Fail("pool should be empty after allocating all slots");
    }
    if pool.alloc().is_some() {
        return TestResult::Fail("alloc on exhausted pool should return None");
    }

    for s in &slots {
        pool.free(*s);
    }
    if pool.free_count() != LSB_TOTAL_SLOTS as u32 {
        return TestResult::Fail("pool should be full again after freeing all slots");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_lsb_alloc_free);

/// Smoke 9: RSA descriptor encoding — function = MODEXP, correct sizes.
fn smoke_ccp_rsa_descriptor_encoding() -> TestResult {
    // RSA-2048: o_len = 256, i_len = 512
    let o_len_2048 = rsa_o_len(2048);
    if o_len_2048 != 256 {
        return TestResult::Fail("RSA-2048 o_len should be 256");
    }
    let i_len_2048 = o_len_2048 * 2;
    if i_len_2048 != 512 {
        return TestResult::Fail("RSA-2048 i_len should be 512");
    }

    // RSA-3072: o_len = 384
    let o_len_3072 = rsa_o_len(3072);
    if o_len_3072 != 384 {
        return TestResult::Fail("RSA-3072 o_len should be 384");
    }

    // rsa_function(2048): byte_len=(2048+7)/8=256; func = 0|(256<<3) = 2048
    let f2048 = rsa_function(2048);
    let mode = f2048 & 0x7;
    let size = (f2048 >> 3) & 0xFFF;
    if mode != RSA_MODE_MODEXP {
        return TestResult::Fail("RSA function mode bits should be MODEXP (0)");
    }
    if size != 256 {
        return TestResult::Fail("RSA-2048 function size field should be 256");
    }

    // Build a descriptor and verify fields.
    let mut desc = Desc::new();
    desc.set_engine(ENGINE_RSA);
    desc.set_function(f2048);
    desc.set_ioc(true);
    desc.set_eom(true);
    desc.set_length(512);
    desc.set_src(0xABCD_0000u64, MEMTYPE_SYSTEM);
    desc.set_dst(0xDEF0_0000u64, MEMTYPE_SYSTEM);
    desc.set_key(0x1234_5678u64, MEMTYPE_SYSTEM);

    if desc.engine() != ENGINE_RSA {
        return TestResult::Fail("RSA descriptor engine field wrong");
    }
    if desc.function() != f2048 {
        return TestResult::Fail("RSA descriptor function field wrong");
    }
    if desc.length() != 512 {
        return TestResult::Fail("RSA descriptor length field wrong");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_rsa_descriptor_encoding);

/// Smoke 10: ECC descriptor encoding — engine=ECC, function=PMUL.
fn smoke_ccp_ecc_descriptor_encoding() -> TestResult {
    // ccp_function.ecc.mode is bits [14:12]; CCP_ENGINE_ECC is 7.
    let f = ecc_function(ECC_FUNC_PMUL);
    if f != 4 << 12 {
        return TestResult::Fail("ECC PMUL function code should be 4 in bits 14:12");
    }
    let f_padd = ecc_function(ECC_FUNC_PADD);
    if f_padd != 3 << 12 {
        return TestResult::Fail("ECC PADD function code should be 3 in bits 14:12");
    }
    if ENGINE_ECC != 7 || ENGINE_DES3 != 2 {
        return TestResult::Fail("engine ids must follow enum ccp_engine");
    }

    let mut desc = Desc::new();
    desc.set_engine(ENGINE_ECC);
    desc.set_function(f);
    desc.set_ioc(true);
    desc.set_eom(true);
    desc.set_length(ECC_SRC_BUF_SIZE as u32);
    desc.set_src(0x1000_0000u64, MEMTYPE_SYSTEM);
    desc.set_dst(0x2000_0000u64, MEMTYPE_SYSTEM);

    if desc.engine() != ENGINE_ECC {
        return TestResult::Fail("ECC descriptor engine field wrong");
    }
    if desc.function() != ECC_FUNC_PMUL << 12 {
        return TestResult::Fail("ECC descriptor function field wrong");
    }
    if desc.length() != ECC_SRC_BUF_SIZE as u32 {
        return TestResult::Fail("ECC descriptor length field wrong");
    }
    if desc.dst_mem() != MEMTYPE_SYSTEM {
        return TestResult::Fail("ECC descriptor dst_mem should be MEMTYPE_SYSTEM");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_ecc_descriptor_encoding);

/// Smoke 11: RSA round-trip on FakeMmio — descriptor bytes verified.
fn smoke_ccp_rsa_fake_mmio_round_trip() -> TestResult {
    use test_support::FakeMmio;

    let mut mmio = FakeMmio::new();
    mmio.queue_int_response(0, INT_COMPLETION);

    let mut ring = [0u32; 128];
    let mut tail = 0u32;

    let res = rsa_modexp_submit(
        &mut mmio,
        2048,
        0x4000,
        0x5000,
        0x6000,
        &mut CmdRing {
            buf: &mut ring,
            tail: &mut tail,
            phys: 0,
        },
    );
    if res.is_err() {
        return TestResult::Fail("rsa_modexp_submit returned error on FakeMmio");
    }
    if tail != 1 {
        return TestResult::Fail("tail should advance to 1 after RSA submit");
    }

    // Verify descriptor at ring slot 0.
    let engine = ((ring[0] >> 20) & 0xF) as u8;
    if engine != ENGINE_RSA {
        return TestResult::Fail("ring descriptor engine should be ENGINE_RSA");
    }
    // function: mode=0 (MODEXP), size=256 at bits[14:3] -> raw=256<<3=2048
    let func = ((ring[0] >> 5) & 0x7FFF) as u16;
    let rsa_size = (func >> 3) & 0xFFF;
    if rsa_size != 256 {
        return TestResult::Fail("RSA descriptor size field should be 256 for 2048-bit key");
    }
    if ring[1] != 512 {
        return TestResult::Fail("RSA descriptor length (dw1) should be 512");
    }
    if ring[2] != 0x4000 {
        return TestResult::Fail("RSA descriptor src_lo should be 0x4000");
    }
    if ring[4] != 0x5000 {
        return TestResult::Fail("RSA descriptor dst_lo should be 0x5000");
    }
    if ring[6] != 0x6000 {
        return TestResult::Fail("RSA descriptor key_lo should be 0x6000");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_rsa_fake_mmio_round_trip);

/// Smoke 12: ECDH P-256 PMUL on FakeMmio — descriptor bytes + buffer layout.
fn smoke_ccp_ecdh_fake_mmio_descriptor() -> TestResult {
    use test_support::FakeMmio;

    let mut mmio = FakeMmio::new();
    mmio.queue_int_response(0, INT_COMPLETION);

    let mut ring = [0u32; 128];
    let mut tail = 0u32;

    // Build P-256 PMUL source buffer from dummy inputs.
    let private_key = [0x42u8; 32];
    let peer_x = [0x11u8; 32];
    let peer_y = [0x22u8; 32];
    let src_buf = build_ecc_pmul_src(&P256_P_BE, &peer_x, &peer_y, &P256_A_BE, &private_key);

    // P.z byte at offset 3*64=192 must be 0x01.
    if src_buf[3 * ECC_OPERAND_SIZE] != 0x01 {
        return TestResult::Fail("P.z byte should be 0x01 at offset 192");
    }
    // First byte of LE modulus slot = last byte of P256_P_BE = 0xFF.
    if src_buf[0] != 0xFF {
        return TestResult::Fail("first byte of LE modulus should be 0xFF");
    }

    let res = ecc_point_op_submit(
        &mut mmio,
        ECC_FUNC_PMUL,
        0x8000,
        ECC_SRC_BUF_SIZE as u32,
        0x9000,
        &mut CmdRing {
            buf: &mut ring,
            tail: &mut tail,
            phys: 0,
        },
    );
    if res.is_err() {
        return TestResult::Fail("ecc_point_op_submit returned error on FakeMmio");
    }
    if tail != 1 {
        return TestResult::Fail("tail should advance to 1 after ECC submit");
    }

    // Verify descriptor at ring slot 0.
    let engine = ((ring[0] >> 20) & 0xF) as u8;
    if engine != ENGINE_ECC {
        return TestResult::Fail("ring descriptor engine should be ENGINE_ECC");
    }
    let func = ((ring[0] >> 5) & 0x7FFF) as u16;
    if func != ECC_FUNC_PMUL << 12 {
        return TestResult::Fail(
            "ECC descriptor function should be ECC_FUNC_PMUL (4) in bits 14:12",
        );
    }
    if ring[1] != ECC_SRC_BUF_SIZE as u32 {
        return TestResult::Fail("ECC descriptor length should be 448");
    }
    if ring[2] != 0x8000 {
        return TestResult::Fail("ECC descriptor src_lo should be 0x8000");
    }
    if ring[4] != 0x9000 {
        return TestResult::Fail("ECC descriptor dst_lo should be 0x9000");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/crypto", smoke_ccp_ecdh_fake_mmio_descriptor);
