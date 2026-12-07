// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CPU-local CPUID state for Linux /proc/cpuinfo consumers.

use alloc::string::String;
use core::fmt::Write;
use narf_arch::x86_64::{cpuid::cpuid, ident, xsave::read_xcr0};
use narf_lib::{percpu, sync::IrqSafeSpinLock};

/// Hardware evidence used by Linux vulnerability reporting. A fault reading
/// an advertised capability MSR remains distinct from a known zero value.
#[derive(Clone, Copy)]
pub(crate) struct VulnerabilityFacts {
    pub vendor: ident::Vendor,
    pub family: u16,
    pub hypervisor: bool,
    pub rtm: bool,
    pub arch_caps: Option<u64>,
    pub btc_no: bool,
    pub srso_no: bool,
    pub tsa_no: bool,
}

#[derive(Clone, Copy)]
pub(super) struct CpuInfo {
    pub(super) id: ident::CpuId,
    max_basic: u32,
    leaf1_edx: u32,
    leaf1_ecx: u32,
    leaf7_ebx: u32,
    leaf7_ecx: u32,
    leaf7_edx: u32,
    leaf7_1_eax: u32,
    ext_edx: u32,
    ext_ecx: u32,
    address_sizes: u32,
    clflush_bytes: u32,
    avx_usable: bool,
    avx512_usable: bool,
    arch_caps: Option<u64>,
    btc_no: bool,
    srso_no: bool,
    tsa_no: bool,
}

static INFO: [IrqSafeSpinLock<Option<CpuInfo>>; percpu::MAX_CPUS] =
    [const { IrqSafeSpinLock::new(None) }; percpu::MAX_CPUS];

/// Called by the pinned CPU telemetry worker, including on CPUs without
/// frequency counters. The slot lock keeps all reads on the same CPU.
pub fn record_current_cpu_info() {
    narf_lib::sync::without_interrupts(|| {
        let Some(slot) = INFO.get(percpu::current_cpu()) else {
            return;
        };
        let mut slot = slot.lock();
        if slot.is_some() {
            return;
        }
        // SAFETY: x86-64 provides leaf 1; optional leaves are bounded by
        // their respective maxima. XGETBV additionally requires OSXSAVE.
        let sample = unsafe {
            let max_basic = cpuid(0, 0).0;
            let (_, ebx, ecx, edx) = cpuid(1, 0);
            let max_ext = cpuid(0x8000_0000, 0).0;
            let (_, _, ext_ecx, ext_edx) = if max_ext >= 0x8000_0001 {
                cpuid(0x8000_0001, 0)
            } else {
                (0, 0, 0, 0)
            };
            let id = ident::read();
            let (leaf7_ebx, leaf7_ecx, leaf7_edx, leaf7_1_eax) = if max_basic >= 7 {
                // Leaf 7 sub-leaf 1 EAX carries AVX512_BF16; its presence
                // is bounded by the sub-leaf count in EAX of sub-leaf 0.
                let (max_sub, ebx, ecx, edx) = cpuid(7, 0);
                let eax1 = if max_sub >= 1 { cpuid(7, 1).0 } else { 0 };
                (ebx, ecx, edx, eax1)
            } else {
                (0, 0, 0, 0)
            };
            let (address_sizes, ext8_ebx, _, _) = if max_ext >= 0x8000_0008 {
                cpuid(0x8000_0008, 0)
            } else {
                (0, 0, 0, 0)
            };
            let amd = matches!(id.vendor, ident::Vendor::Amd | ident::Vendor::Hygon);
            let (ext21_eax, _, ext21_ecx, _) = if amd && max_ext >= 0x8000_0021 {
                cpuid(0x8000_0021, 0)
            } else {
                (0, 0, 0, 0)
            };
            // AVX-512 needs the opmask + ZMM_Hi + Hi16 group in XCR0 on
            // top of the AVX state: all three bits, never a partial group
            // (the all-or-nothing group in `xsave::XSAVE_AVX512_GROUP`).
            // Read XCR0 once; the AVX usability check already reads it.
            let xcr0 = read_xcr0();
            let avx_usable = ecx & (1 << 28) != 0 && ecx & (1 << 27) != 0 && xcr0 & 6 == 6;
            let avx512_usable = avx_usable && xcr0 & 0xE0 == 0xE0;
            CpuInfo {
                id,
                max_basic,
                leaf1_edx: edx,
                leaf1_ecx: ecx,
                leaf7_ebx,
                leaf7_ecx,
                leaf7_edx,
                leaf7_1_eax,
                ext_edx,
                ext_ecx,
                address_sizes,
                clflush_bytes: if edx & (1 << 19) != 0 {
                    ((ebx >> 8) & 255) * 8
                } else {
                    0
                },
                avx_usable,
                avx512_usable,
                // CPUID.7:EDX[29] enumerates IA32_ARCH_CAPABILITIES.
                // As in Linux x86_read_arch_cap_msr(), sample it only on
                // this CPU. A VMM may advertise the MSR and fault its read.
                arch_caps: if leaf7_edx & (1 << 29) != 0 {
                    narf_arch::x86_64::msr::rdmsr_or_gp(0x10a).ok()
                } else {
                    Some(0)
                },
                btc_no: amd && ext8_ebx & (1 << 29) != 0,
                srso_no: ext21_eax & (1 << 29) != 0,
                tsa_no: ext21_ecx & 0b110 == 0b110,
            }
        };
        *slot = Some(sample);
    });
}

pub(super) fn get(cpu: u32) -> Option<CpuInfo> {
    *INFO.get(cpu as usize)?.lock()
}

pub(crate) fn vulnerability_facts(cpu: usize) -> Option<VulnerabilityFacts> {
    let info = INFO.get(cpu)?.lock();
    let sample = info.as_ref()?;
    Some(VulnerabilityFacts {
        vendor: sample.id.vendor,
        family: sample.id.family,
        hypervisor: sample.leaf1_ecx & (1 << 31) != 0,
        rtm: sample.leaf7_ebx & (1 << 11) != 0,
        arch_caps: sample.arch_caps,
        btc_no: sample.btc_no,
        srso_no: sample.srso_no,
        tsa_no: sample.tsa_no,
    })
}

impl CpuInfo {
    pub(super) fn write_fields(&self, out: &mut String) {
        let _ = writeln!(out, "cpuid level\t: {}", self.max_basic);
        let phys = self.address_sizes & 255;
        let virt = (self.address_sizes >> 8) & 255;
        if phys != 0 && virt != 0 {
            let _ = writeln!(
                out,
                "address sizes\t: {phys} bits physical, {virt} bits virtual"
            );
        }
        if self.clflush_bytes != 0 {
            let _ = writeln!(out, "clflush size\t: {}", self.clflush_bytes);
        }
        // Linux arch/x86/include/asm/cpufeatures.h spellings. Flags that
        // depend on YMM state also require the OS to save and restore it.
        out.push_str("flags\t\t:");
        let mut flags = |bits: u32, names: &[(u8, &str)]| {
            for &(bit, name) in names {
                if bits & (1 << bit) != 0 {
                    out.push(' ');
                    out.push_str(name);
                }
            }
        };
        flags(
            self.leaf1_edx,
            &[
                (0, "fpu"),
                (3, "pse"),
                (4, "tsc"),
                (5, "msr"),
                (6, "pae"),
                (8, "cx8"),
                (9, "apic"),
                (13, "pge"),
                (15, "cmov"),
                (19, "clflush"),
                (23, "mmx"),
                (24, "fxsr"),
                (25, "sse"),
                (26, "sse2"),
                (28, "ht"),
            ],
        );
        flags(self.ext_edx, &[(20, "nx"), (27, "rdtscp"), (29, "lm")]);
        flags(
            self.leaf1_ecx,
            &[
                (0, "pni"),
                (1, "pclmulqdq"),
                (5, "vmx"),
                (9, "ssse3"),
                (13, "cx16"),
                (19, "sse4_1"),
                (20, "sse4_2"),
                (22, "movbe"),
                (23, "popcnt"),
                (25, "aes"),
                (30, "rdrand"),
                (31, "hypervisor"),
            ],
        );
        flags(self.ext_ecx, &[(0, "lahf_lm"), (2, "svm")]);
        flags(
            self.leaf7_ebx,
            &[
                (3, "bmi1"),
                (8, "bmi2"),
                (9, "erms"),
                (18, "rdseed"),
                (19, "adx"),
                (29, "sha_ni"),
            ],
        );
        if self.avx_usable {
            flags(self.leaf1_ecx, &[(12, "fma"), (28, "avx"), (29, "f16c")]);
            flags(self.leaf7_ebx, &[(5, "avx2")]);
        }
        // AVX-512: each subset is reported only when the CPU advertises
        // it in CPUID leaf 7 *and* the live XCR0 carries the opmask +
        // ZMM_Hi + Hi16 group, so userspace never sees state the kernel
        // does not save across a context switch. Bit positions are Intel
        // SDM CPUID leaf 7 (cross-checked against Go `internal/cpu` and
        // `iced-x86` `CpuidFeature`). `vaes` / `vpclmulqdq` / `gfni` are
        // deliberately not listed: they are not `avx512*`-named and have
        // different usability rules.
        if self.avx512_usable {
            flags(
                self.leaf7_ebx,
                &[
                    (16, "avx512f"),
                    (17, "avx512dq"),
                    (21, "avx512ifma"),
                    (26, "avx512pf"),
                    (27, "avx512er"),
                    (28, "avx512cd"),
                    (30, "avx512bw"),
                    (31, "avx512vl"),
                ],
            );
            flags(
                self.leaf7_ecx,
                &[
                    (1, "avx512vbmi"),
                    (6, "avx512vbmi2"),
                    (11, "avx512vnni"),
                    (12, "avx512bitalg"),
                    (14, "avx512vpopcntdq"),
                ],
            );
            flags(
                self.leaf7_edx,
                &[
                    (2, "avx512_4vnniw"),
                    (3, "avx512_4fmaps"),
                    (8, "avx512_vp2intersect"),
                ],
            );
            flags(self.leaf7_1_eax, &[(5, "avx512_bf16")]);
        }
        out.push('\n');
    }
}

fn smoke_lscpu_cpuid_fields() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mut sample = CpuInfo {
        id: ident::read(),
        max_basic: 31,
        leaf1_edx: 1 << 26,
        leaf1_ecx: (1 << 5) | (1 << 28),
        leaf7_ebx: 1 << 5,
        leaf7_ecx: 0,
        leaf7_edx: 0,
        leaf7_1_eax: 0,
        ext_edx: 1 << 29,
        ext_ecx: 0,
        address_sizes: (48 << 8) | 39,
        clflush_bytes: 64,
        avx_usable: false,
        avx512_usable: false,
        arch_caps: Some(0),
        btc_no: false,
        srso_no: false,
        tsa_no: false,
    };
    let mut out = String::new();
    sample.write_fields(&mut out);
    if !out.contains("address sizes\t: 39 bits physical, 48 bits virtual\n")
        || !out.contains("flags\t\t: sse2 lm vmx\n")
        || !out.contains("clflush size\t: 64\n")
    {
        return TestResult::Fail("lscpu CPUID feature or address-size decoding is wrong");
    }
    sample.avx_usable = true;
    sample.address_sizes = 0;
    out.clear();
    sample.write_fields(&mut out);
    if out.contains("address sizes") || !out.contains(" avx avx2\n") {
        return TestResult::Fail(
            "extended flags or missing address-width leaf handled incorrectly",
        );
    }
    // AVX-512 (issue #3107): the leaf-7 subset is reported when the CPU
    // advertises it and the live XCR0 carries the group, and hidden when
    // the group is absent even with the CPUID bits set.
    sample.leaf7_ebx = (1 << 5)
        | (1 << 16)
        | (1 << 17)
        | (1 << 21)
        | (1 << 26)
        | (1 << 27)
        | (1 << 28)
        | (1 << 30)
        | (1 << 31);
    sample.leaf7_ecx = (1 << 1) | (1 << 6) | (1 << 11) | (1 << 12) | (1 << 14);
    sample.leaf7_edx = (1 << 2) | (1 << 3) | (1 << 8);
    sample.leaf7_1_eax = 1 << 5;
    sample.avx512_usable = true;
    out.clear();
    sample.write_fields(&mut out);
    if !out.contains(
        " avx512f avx512dq avx512ifma avx512pf avx512er avx512cd avx512bw avx512vl \
         avx512vbmi avx512vbmi2 avx512vnni avx512bitalg avx512vpopcntdq avx512_4vnniw \
         avx512_4fmaps avx512_vp2intersect avx512_bf16\n",
    ) {
        return TestResult::Fail("avx512 flags missing from cpuinfo despite CPUID + XCR0");
    }
    sample.avx512_usable = false;
    out.clear();
    sample.write_fields(&mut out);
    if out.contains("avx512") {
        return TestResult::Fail("avx512 flags reported without the XCR0 group");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/procfs/lscpu", smoke_lscpu_cpuid_fields);
