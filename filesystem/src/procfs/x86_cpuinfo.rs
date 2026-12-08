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

/// `NCAPINTS`: Linux's capability words.
const NCAPINTS: usize = 22;

// Linux `cpufeatures.h` capability words of the CPUID registers sampled
// here. Linux copies each register into its word as is, so a flag's
// `X86_FEATURE_*` number is `word * 32 + bit`.
const CPUID_1_EDX: usize = 0;
const CPUID_8000_0001_EDX: usize = 1;
const CPUID_1_ECX: usize = 4;
const CPUID_8000_0001_ECX: usize = 6;
const CPUID_7_0_EBX: usize = 9;
const CPUID_7_1_EAX: usize = 12;
const CPUID_7_ECX: usize = 16;
const CPUID_7_EDX: usize = 18;

/// What a flag group needs besides its CPUID bit.
#[derive(Clone, Copy)]
enum Gate {
    Always,
    /// The OS saves the YMM state.
    Avx,
    /// The OS saves the AVX-512 state as well.
    Avx512,
}

type FlagGroup = (usize, Gate, &'static [(u8, &'static str)]);

/// The flags this kernel detects, in `/proc/cpuinfo` order: capability
/// word, gate, and (CPUID bit, Linux `cpufeatures.h` spelling). Flags that
/// depend on YMM state also require the OS to save and restore it.
///
/// AVX-512: each subset is reported only when the CPU advertises it in
/// CPUID leaf 7 *and* the live XCR0 carries the opmask + ZMM_Hi + Hi16
/// group, so userspace never sees state the kernel does not save across a
/// context switch. Bit positions are Intel SDM CPUID leaf 7 (cross-checked
/// against Go `internal/cpu` and `iced-x86` `CpuidFeature`). `vaes` /
/// `vpclmulqdq` / `gfni` are deliberately not listed: they are not
/// `avx512*`-named and have different usability rules.
const FLAGS: &[FlagGroup] = &[
    (
        CPUID_1_EDX,
        Gate::Always,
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
    ),
    (
        CPUID_8000_0001_EDX,
        Gate::Always,
        &[(20, "nx"), (27, "rdtscp"), (29, "lm")],
    ),
    (
        CPUID_1_ECX,
        Gate::Always,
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
    ),
    (
        CPUID_8000_0001_ECX,
        Gate::Always,
        &[(0, "lahf_lm"), (2, "svm")],
    ),
    (
        CPUID_7_0_EBX,
        Gate::Always,
        &[
            (3, "bmi1"),
            (8, "bmi2"),
            (9, "erms"),
            (18, "rdseed"),
            (19, "adx"),
            (29, "sha_ni"),
        ],
    ),
    (
        CPUID_1_ECX,
        Gate::Avx,
        &[(12, "fma"), (28, "avx"), (29, "f16c")],
    ),
    (CPUID_7_0_EBX, Gate::Avx, &[(5, "avx2")]),
    (
        CPUID_7_0_EBX,
        Gate::Avx512,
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
    ),
    (
        CPUID_7_ECX,
        Gate::Avx512,
        &[
            (1, "avx512vbmi"),
            (6, "avx512vbmi2"),
            (11, "avx512vnni"),
            (12, "avx512bitalg"),
            (14, "avx512vpopcntdq"),
        ],
    ),
    (
        CPUID_7_EDX,
        Gate::Avx512,
        &[
            (2, "avx512_4vnniw"),
            (3, "avx512_4fmaps"),
            (8, "avx512_vp2intersect"),
        ],
    ),
    (CPUID_7_1_EAX, Gate::Avx512, &[(5, "avx512_bf16")]),
];

impl CpuInfo {
    fn register(&self, word: usize) -> u32 {
        match word {
            CPUID_1_EDX => self.leaf1_edx,
            CPUID_8000_0001_EDX => self.ext_edx,
            CPUID_1_ECX => self.leaf1_ecx,
            CPUID_8000_0001_ECX => self.ext_ecx,
            CPUID_7_0_EBX => self.leaf7_ebx,
            CPUID_7_1_EAX => self.leaf7_1_eax,
            CPUID_7_ECX => self.leaf7_ecx,
            CPUID_7_EDX => self.leaf7_edx,
            _ => 0,
        }
    }

    fn gate_open(&self, gate: Gate) -> bool {
        match gate {
            Gate::Always => true,
            Gate::Avx => self.avx_usable,
            Gate::Avx512 => self.avx512_usable,
        }
    }

    /// The detected flags, in `/proc/cpuinfo` order, with their
    /// `X86_FEATURE_*` numbers.
    fn flags(&self) -> impl Iterator<Item = (usize, &'static str)> + '_ {
        FLAGS
            .iter()
            .filter(|(_, gate, _)| self.gate_open(*gate))
            .flat_map(move |&(word, _, names)| {
                let bits = self.register(word);
                names
                    .iter()
                    .filter(move |(bit, _)| bits & (1 << bit) != 0)
                    .map(move |&(bit, name)| (word * 32 + usize::from(bit), name))
            })
    }

    /// The detected flags as Linux capability words (`x86_capability`).
    fn capability_words(&self) -> [u32; NCAPINTS] {
        let mut words = [0u32; NCAPINTS];
        for (feature, _) in self.flags() {
            words[feature / 32] |= 1 << (feature % 32);
        }
        words
    }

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
        out.push_str("flags\t\t:");
        for (_, name) in self.flags() {
            out.push(' ');
            out.push_str(name);
        }
        out.push('\n');
    }
}

/// `boot_cpu_data.x86_vendor` (`X86_VENDOR_*`, asm/processor.h). A vendor
/// string no x86_64 `cpu_dev` claims, "VIA VIA VIA " among them, is
/// `X86_VENDOR_UNKNOWN`.
fn linux_vendor(vendor: ident::Vendor) -> u8 {
    match vendor {
        ident::Vendor::Intel => 0,
        ident::Vendor::Amd => 2,
        ident::Vendor::Centaur => 5,
        ident::Vendor::Hygon => 9,
        ident::Vendor::Zhaoxin => 10,
        ident::Vendor::Via | ident::Vendor::Other(_) => 0xff,
    }
}

/// `drivers/base/cpu.c::print_cpu_modalias` with x86's
/// `CPU_FEATURE_TYPEFMT` (`"x86,ven%04Xfam%04Xmod%04X"`), then
/// `",%04X"` per capability bit in ascending order.
fn format_modalias(id: &ident::CpuId, words: &[u32; NCAPINTS]) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "cpu:type:x86,ven{:04X}fam{:04X}mod{:04X}:feature:",
        linux_vendor(id.vendor),
        id.family,
        id.model
    );
    for (word, &bits) in words.iter().enumerate() {
        for bit in 0..32 {
            if bits & (1 << bit) != 0 {
                let _ = write!(out, ",{:04X}", word * 32 + bit);
            }
        }
    }
    out.push('\n');
    out
}

/// `/sys/devices/system/cpu/modalias`: the boot CPU's vendor, family and
/// model, and the features every sampled CPU has. Linux prints
/// `boot_cpu_data`, whose capability words `identify_cpu` ANDs with each
/// CPU's as it comes up; a CPU's sample here is taken once, on that CPU,
/// by its telemetry worker (this read samples the CPU it runs on too).
///
/// LINUX-GAP: the features are the ones this kernel detects (the
/// `/proc/cpuinfo` flags). Linux also lists the unnamed bits of the CPUID
/// words it copies, and its synthetic and scattered words (3, 7, 8, 11,
/// 13-15, 17, 19-21), which NARF does not compute.
pub(crate) fn cpu_modalias() -> String {
    record_current_cpu_info();
    let boot = get(0).map(|sample| sample.id).unwrap_or_else(ident::read);
    let mut common: Option<[u32; NCAPINTS]> = None;
    for slot in INFO.iter() {
        let Some(sample) = *slot.lock() else {
            continue;
        };
        let words = sample.capability_words();
        common = Some(match common {
            None => words,
            Some(mut acc) => {
                for (a, w) in acc.iter_mut().zip(words) {
                    *a &= w;
                }
                acc
            }
        });
    }
    format_modalias(&boot, &common.unwrap_or([0; NCAPINTS]))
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

/// `print_cpu_modalias`: the type, then each detected feature's
/// `X86_FEATURE_*` number in ascending order (word * 32 + CPUID bit), with
/// the same usability gates as the cpuinfo flags.
fn smoke_cpu_modalias_features() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mut id = ident::read();
    id.vendor = ident::Vendor::Amd;
    id.family = 0x19;
    id.model = 0x74;
    let mut sample = CpuInfo {
        id,
        max_basic: 16,
        // fpu (0x0000), sse2 (0x001A); bit 10 is not a detected flag.
        leaf1_edx: 1 | (1 << 26) | (1 << 10),
        // sse4_2 (4*32+20 = 0x0094), avx (4*32+28) gated off below.
        leaf1_ecx: (1 << 20) | (1 << 28),
        // avx2 (9*32+5) gated off.
        leaf7_ebx: 1 << 5,
        leaf7_ecx: 0,
        leaf7_edx: 0,
        leaf7_1_eax: 0,
        // lm (1*32+29 = 0x003D).
        ext_edx: 1 << 29,
        // svm (6*32+2 = 0x00C2).
        ext_ecx: 1 << 2,
        address_sizes: 0,
        clflush_bytes: 0,
        avx_usable: false,
        avx512_usable: false,
        arch_caps: Some(0),
        btc_no: false,
        srso_no: false,
        tsa_no: false,
    };
    let want = "cpu:type:x86,ven0002fam0019mod0074:feature:,0000,001A,003D,0094,00C2\n";
    if format_modalias(&sample.id, &sample.capability_words()) != want {
        return TestResult::Fail("modalias must list the detected features in X86_FEATURE order");
    }
    // With the YMM state saved: avx (0x009C) and avx2 (0x0125).
    sample.avx_usable = true;
    sample.id.vendor = ident::Vendor::Via;
    let want = "cpu:type:x86,ven00FFfam0019mod0074:feature:,0000,001A,003D,0094,009C,00C2,0125\n";
    if format_modalias(&sample.id, &sample.capability_words()) != want {
        return TestResult::Fail("gated features and an unknown vendor are wrong");
    }
    // The live file: this CPU's sample is part of it, and every listed
    // feature is a cpuinfo flag of this CPU.
    let live = cpu_modalias();
    let here = get(percpu::current_cpu() as u32).map(|s| s.capability_words());
    let Some((head, features)) = live.trim_end().split_once(":feature:") else {
        return TestResult::Fail("live modalias lacks :feature:");
    };
    if !head.starts_with("cpu:type:x86,ven") || !live.ends_with('\n') {
        return TestResult::Fail("live modalias type is malformed");
    }
    let Some(here) = here else {
        return TestResult::Fail("reading the modalias must sample this CPU");
    };
    for f in features.split(',').filter(|f| !f.is_empty()) {
        let Ok(n) = usize::from_str_radix(f, 16) else {
            return TestResult::Fail("feature numbers must be hex");
        };
        if f.len() != 4 || n / 32 >= NCAPINTS || here[n / 32] & (1 << (n % 32)) == 0 {
            return TestResult::Fail("a listed feature is not one this CPU has");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/procfs/lscpu", smoke_cpu_modalias_features);
