# Panther (Pixel 7 / GS201) regulators + power domains — design

Status: **PROVISIONAL, design-first.** No policy in this document is
adopted until Daniel approves it or explicitly accepts it as provisional
(issue #5679 exit criteria). This lane ships no driver, enables/disables
no rail, and touches no device. Tracker #5676, dependency clocks #5677
(in flight).

Evidence classes: **[image]** parsed from the M0 factory image DTB/DTBO
(`gs201-1.dtb` b0 + panther MP overlay `dtbo.img.22.dtbo`, build
CP4A.261205.008.B2); **[tree]** NARF origin/main `ba56d065`;
**[source]** external, cited; **[unknown]** not established — do not
assume, do not code against it.

## 1. Rail map evidence

### 1.1 Two Samsung PMICs, neither on an AP I2C bus [image]

| Chip | DT node | Bus (overlay fixup target) | Rails |
|---|---|---|---|
| S2MPG12 (main) | `s2mpg12mfd@1f`, `samsung,s2mpg12mfd` | `acpm_mfd_bus0` = `/acpm_mfd_bus@18100000`, `google,i2c-acpm` | 10 BUCK + 28 LDO |
| S2MPG13 (sub) | `s2mpg13mfd@2f`, `samsung,s2mpg13mfd` | `acpm_mfd_bus1` = `/acpm_mfd_bus@18110000`, `google,i2c-acpm` | 14 BUCK (1–10, A, BOOST, C, D) + 28 LDO |

80 S2MP rails total. Register access is therefore **mediated by ACPM
firmware** (APM mailbox `/acpm_ipc`, `google,gs-acpm-ipc` @
`0x18210000` + SRAM `0x18500000`), not direct AP I2C [image]. This is
the single most important structural fact: a NARF regulator provider
for these chips cannot probe, read, or write anything until an ACPM
IPC transport exists, and ACPM also owns DVFS on the CPU/GPU/MIF rails
below. Vendor kernel loads `s2mpg12-regulator.ko` /
`s2mpg13-regulator.ko` + `s2mpg1x-gpio` as first-stage modules
**[source: pantah/lynx modules.load,
https://android.googlesource.com/device/google/pantah-kernel/+/41c9479ed334ca1d06e4bab0c9150d4952f177df/kasan/modules.load]**.
Mainline `drivers/regulator/regulator-s2mps.c` covers the older
S2MPS family; S2MPG12/13 support in mainline is via the Samsung SEC
MFD (`s2mpg1x`) work and is not established here as complete
**[unknown]** — do not assume mainline register tables transfer.

Each rail node carries `regulator-name`, `schematic-name`,
`subsys-name`, `regulator-min/max-microvolt`,
`regulator-initial-mode`, and on bucks OCP-warning properties on the
parent MFD (`b*_ocp_warn_*`, `buck_ocp_ctrl*`) [image]. The min/max
values are DT constraint ranges, **not** operating voltages; this
design deliberately does not tabulate per-rail voltages, because the
operating point is set by bootloader/ACPM/DVFS state we have not
measured. Any future table must come from DT constraints + measured
readback, never from this document.

Schematic-name map (the useful part — what each rail feeds) [image]:

- **S2MPG12 bucks:** BUCK1 `VDD_MIF`, BUCK2 `VDD_CPUCL2` (big),
  BUCK3 `VDD_CPUCL1` (mid), BUCK4 `VDD_CPUCL0` (little), BUCK5
  `VDD_INT`, BUCK6/8/9 LDO-supply (`LLDO1/2/3`), BUCK7 `VDD_INT_M`,
  BUCK10 `VDD_TPU`.
- **S2MPG13 bucks:** BUCK1 `VDD_CAM`, BUCK2 `VDD_G3D` (GPU), BUCK3/6/10
  `LLDO`, BUCK4 `VDD2H_MEM`, BUCK5 `VDDQ_MEM`, BUCK7 `MLDO`, BUCK8
  `VDD_G3D_L2`, BUCK9 `VDD_AOC`, BUCKA/C/D + BUCKBOOST IO/LDO supply.
- **LDOs of desktop relevance:** G12 LDO7 `VDD_HSI`, LDO8–10 `USB`,
  LDO16/18 `PCIE0`, LDO25 `TSP_DVDD` (touch), LDO26 `TS_AVDD`,
  LDO27 `DISP_VCI`, LDO28 `DISP`; G13 LDO2 `PLL_MIPI_UFS`, LDO3/18
  `PCIE1`, LDO12 `CAMIO`, LDO13 `DPAUX`, LDO21 `VDD2L_MEM`. Remainder:
  ALIVE/PLL/TCXO/AOC-retention/DMIC/GNSS/UDFPS/sensors/prox/spare.
- **Consumer bindings are sparse in the overlay** [image]: only a
  handful of `*-supply` phandles resolve to S2MP rails (e.g.
  `s2mpg13_ldo12-supply`, camera `pp3200_bb`/`pp1300`). Most rails have
  no DT consumer at all — stock relies on always-on + ACPM + driver
  name lookup, not a complete DT supply graph. NARF cannot derive
  "who needs what" from DT alone.

### 1.2 MAX77759 is not a regulator provider here [image]

On `hsi2c_13` (`/hsi2c@10D60000`, `samsung,exynos5-hsi2c`, disabled in
base DTB, enabled by overlay): `max77729pmic@66`
(`maxim,max77729pmic`), `max77759fg@36` (fuel gauge, battery model in
DT), `max77759chrg@69` (charger), plus `max77759tcpc@25` (Type-C/PD,
same bus). No regulator child nodes. Its power role is
charging/gauge/Type-C VBUS — a Wave B/C readout-then-control lane
(programme §5), **not** part of the SoC rail framework. Conflating it
with S2MP rails would be a design error. Also present: `slg51002@75`
camera LDOs on `hsi2c_8`, fixed regulators for display
(`disp_vddi/vddr/vddd/vci/bl_en`, all `status=disabled` +
`regulator-boot-on` in base DTB), `ufs-vcc` fixed regulator
(`regulator-boot-on`, GPIO), camera fixed supplies
(`PP3200_BB_CAM`/`PP1300_CAM`/`PP2800_LDAF`) [image].

### 1.3 `s2mpu` ≠ S2MP PMIC [image]

The many `google,s2mpu` nodes and bootargs
`kvm-arm.protected_modules=exynos-pd,pkvm_s2mpu` are the Stage-2
memory-protection units, unrelated to the PMICs despite the name.
Naming in NARF must not collide (`s2mpg12/13` for PMIC, `s2mpu` for
protection).

## 2. Always-on / bootloader-left-on rails

[image] Of the 80 S2MP rails: **53 `regulator-always-on`, 2
`regulator-boot-on`** (G13 LDO5 prox, LDO7 sensors), 25 neither
(mostly spare + USB/HSI/touch/display/camera LDOs listed above).
Every BUCK on both chips is always-on. Base DTB bootargs carry
`clk_ignore_unused` [image] — stock itself does not gate what it does
not understand at boot.

What the bootloader (ABL) actually leaves on, at what voltage/mode,
is **[unknown]** from the image; `regulator-initial-mode` values
(0/1/3 seen) are vendor mode encodings whose semantics are
**[unknown]** without the vendor regulator source. The always-on set
is strong evidence for "stock never turns these off", and zero
evidence about safe voltages.

**Design rule proposed (Daniel-call D1):** NARF treats every
always-on/boot-on rail, and every rail whose consumer set is unknown,
as **bootloader-owned and untouchable** — no disable, no voltage
change, no mode change — until (a) ACPM readback exists, (b) the
consumer is identified, and (c) Daniel approves that rail class.
This is the regulator analogue of `clk_ignore_unused` (programme §8:
"never gate unknown clocks").

## 3. Power domains [image]

22 `samsung,exynos-pd` nodes, `#power-domain-cells=<0>`, `reg` window
`0x20` bytes each in the `0x18061xxx–0x18062xxx` PMU region:
`aoc` (disabled), `eh`, `g3d`, `embedded_g3d` (child of `g3d`),
`hsi0`, `hsi2` (disabled), `disp`, `dpu` (child of `disp`), `g2d`,
`mfc`, `csis`, `pdp`, `g3aa`, `ipp` (child of `pdp`), `itp`, `dns`
(child of `itp`), `mcsc`, `gdc`, `tnr`, `bo`, `tpu`, `aur`.
~101 `power-domains` consumer references in base DTB (heaviest:
`tnr` 12, `dpu` 10, `g2d/gdc/mcsc` 8).

Vendor-only properties on every PD: `cal_id`, `cmu_id`, `need_smc`
(embedded_g3d: `cal_id` only), plus `skip-idle-ip` on some and
`power-down-ok=<3>` on `hsi0` only [image]. Raw values are
little-endian-looking packed words; **semantics are [unknown]** from
DT alone. `need_smc` + bootargs `protected_modules=exynos-pd`
strongly suggest PD transitions go through secure firmware (SMC /
cal-if), not plain MMIO writes to the `reg` window. Mainline
`drivers/pmdomain/samsung/exynos-pm-domains.c` implements the older
Exynos LOCAL_PWR_CFG/STATUS MMIO model (`samsung,exynos4210-pd` /
`exynos5433-pd` compatibles, write cfg at +0, poll status at +4)
**[source: https://www.kernel.org/doc/Documentation/devicetree/bindings/power/pd-samsung.txt]**,
and GS101 support was still being added via a PMU regmap because
"direct mmio register access to the PMU registers doesn't
necessarily work" on Google SoCs **[source:
https://patchwork.kernel.org/project/linux-samsung-soc/patch/20260318-gs101-pd-v8-5-241523460b10@linaro.org/]**.
GS201's `samsung,exynos-pd` compatible matches neither mainline
binding. **Do not assume the MMIO model works on GS201.**

Desktop-relevant PDs: `disp`/`dpu` (display), `g3d`/`embedded_g3d`
(GPU), `hsi0` (USB/HSI — note `power-down-ok`), `eh`, `aur`/`aoc`
(audio/sensors, D4). The rest (camera/codec/TPU/GDC/TNR/BO/MFC/CSIS/
PDP/IPP/DNS/ITP/MCSC/G2D) have no D0–D3 consumer.

**PD sequencing proposed (Daniel-call D2):** parent-before-child on
power-up (`disp`→`dpu`, `g3d`→`embedded_g3d`, `pdp`→`ipp`,
`itp`→`dns`), reverse on power-down, refcounted, with clock
enable/disable (#5677) ordered inside the PD transition and a
bounded status poll with timeout-as-error (never spin, never assume
success). Whether the transition primitive is SMC, ACPM, or MMIO is
**[unknown]** and gates the driver, not this design.

## 4. Brown-out and damage risks

1. **CPU/MIF/DDR rails are DVFS-owned.** G12 BUCK1–5, G13
   BUCK4/5/21 (mem), G13 BUCK2/8 (GPU): lowering voltage under a
   running clock, or raising clock before voltage, browns out the
   SoC. ACPM owns these operating points; NARF must not write them
   directly, ever, without the ACPM DVFS protocol (programme §5:
   fixed conservative clocks first).
2. **Always-on ≠ safe to touch.** 53 always-on rails include ALIVE,
   PLL/TCXO, AOC-retention: disabling one can kill the AP, the
   always-on domain, or the next boot. There is no recovery path
   short of power cycle, and possibly a latched PMIC fault
   **[unknown]**.
3. **OCP/SMPL machinery exists for a reason.** Parent MFDs carry
   per-buck OCP warning thresholds/masks and the overlay has a
   `smpl-warn` pin + `google,mitigation` (battery voltage-droop
   frequency caps per CPU cluster/GPU/TPU) [image]. Stock actively
   mitigates droop under load; NARF with fixed clocks and no
   mitigation must keep load conservative (thermal/DVFS lane) rather
   than discover SMPL shutdown empirically.
4. **Sequencing hazards:** panel rails (`DISP_VCI`, `disp_*` fixed
   regulators) vs DECON/DSIM PD+clocks; PCIe rails (G12 LDO16/18,
   G13 LDO3/18) vs link training; UFS `ufs-vcc` + `PLL_MIPI_UFS` vs
   PHY. Wrong order = wedged IP or silent corruption, not a clean
   error. Each Wave B/C driver must state its rail/PD/clock order
   from evidence, not trial.
5. **IRQ storm precedent:** community Linux reports the S2MPG13
   raising in-band interrupts on the S2MPG12 IRQ line, unhandled,
   until the core disables the IRQ — taking RTC alarm with it
   **[source: https://github.com/omamobile/linux-omamobile/issues/452]**.
   Probing the sub-PMIC without masking/handling its interrupt
   sources is a known footgun; mask-first is a probe requirement.
6. **Charger path is safety-relevant and separate:** MAX77759
   charger control only after gauge readout is trusted, battery
   temperature guard first (programme §5). Nothing in this design
   authorizes charge-rate changes.

## 5. Regulator / PD framework shape (proposed)

[tree] NARF has `power/` (runtime-PM, device-PM, cpufreq, thermal,
PSCI) but **no regulator framework and no generic power-domain
(genpd) framework**; the only DT `power-domains` consumer parsing is
Qualcomm RPMh (`drivers/soc/qcom`). So this is a new framework, and
its shape is a Daniel call, not a detail.

Proposed shape (Daniel-call D3), Linux-shaped per programme §8
("framework hooks shaped like Linux DT bindings, not board-file
hacks"):

- `power/regulator`: provider trait (`enable/disable/is_enabled`,
  `set_voltage` range-checked against DT min/max, `get_voltage`
  readback-only), consumer handle resolved from DT `*-supply`
  phandle + `regulator-name` fallback, refcounted enable,
  always-on/boot-on rails registered as **locked** (disable and
  voltage-set return a distinct `BootloaderOwned` error, not
  success). Fixed regulators (GPIO) as the first, simplest provider.
- `power/pmdomain`: genpd-shaped provider/consumer, DT
  `power-domains` + `#power-domain-cells` parsing (GS201 uses 0
  cells), parent/child tree from DT, refcounted power on/off with
  the §3 ordering, `power-down-ok`-style opt-in before any domain
  may actually gate.
- Providers bind from DT compatibles: `regulator-fixed` first;
  `samsung,s2mpg12mfd`/`s2mpg13mfd` only behind an ACPM transport
  trait (mockable for fixture tests); `samsung,exynos-pd` behind a
  transition-primitive trait (SMC/ACPM/MMIO undecided, §3).
- **Fixture-first:** DT-parse fixtures from the M0 artifacts
  (rail census, always-on set, PD tree, consumer counts above are
  the expected values), mock ACPM/transition backends, negative
  tests that locked rails refuse disable/voltage changes. No
  silicon claim until readback on device.
- Module/domain posture: providers are ordinary drivers under the
  domain model; DMA rules unchanged (programme §8). No eager
  allocation at boot for unused rails/domains.

## 6. What Wave B/C drivers may assume

Until Daniel decides otherwise, the safe contract is:

- **May assume:** bootloader-left-on state persists; display
  framebuffer path, USB gadget, UFS, PCIe/Wi-Fi blocks are powered
  as ABL left them *if* their PD was left on — which is itself
  **[unknown]** per domain and must be read back (status poll /
  ACPM query) before first MMIO touch, or the driver fails closed.
- **May not assume:** any rail can be enabled/disabled/re-voltaged;
  any PD can be gated or ungated; `regulator-initial-mode` or
  `need_smc`/`cal_id`/`cmu_id` semantics; mainline Exynos PD MMIO
  semantics; MAX77759 rails exist.
- **Must do:** declare rail/PD/clock dependencies in DT terms,
  request them through the framework (even if the framework
  initially returns `BootloaderOwned`/already-on), and state
  sequencing order with evidence. Drivers that "just work" because
  ABL left things on must say so in their PR, so the assumption is
  visible when it breaks.

## 7. Daniel-call list (grouped, with leans)

- **D1 — Untouched-rail policy.** Lean: §2 rule (always-on/boot-on/
  unknown-consumer rails are bootloader-owned, framework-enforced
  refusal) until ACPM readback + per-class approval. Alternative:
  allow disabling named non-always-on spare/display/USB LDOs early
  for power measurement. Cost of lean: higher idle draw, no
  rail-level power experiments in Wave B.
- **D2 — PD transition primitive + gating policy.** Lean: design
  for SMC/cal-if first (evidence: `need_smc`, `protected_modules`),
  treat MMIO as unproven; no PD gating at all in Wave B (power-up
  requests only, refcounted, `power-down-ok` domains excepted only
  with evidence). Alternative: probe MMIO status read-only first to
  learn state without transitions. (Read-only status probing still
  needs a silicon lane + your go-ahead; not in this design lane.)
- **D3 — Framework shape.** Lean: §5 Linux-shaped regulator+genpd
  in `power/`, DT-bound, locked-rail semantics, fixture-first.
  Alternative: minimal panther-only rail/PD table in the board
  driver, generalize later. Cost of lean: more upfront framework
  code; cost of alternative: board-file hacks programme §8 forbids,
  and Wave C drivers hardcode assumptions.
- **D4 — ACPM ownership boundary.** Lean: ACPM is a hard dependency
  — S2MP provider and DVFS wait for an ACPM IPC lane; Wave B
  proceeds on bootloader-left-on + fixed regulators only.
  Alternative: attempt direct PMIC access bypassing ACPM.
  (Evidence says the chips aren't on an AP bus, so the alternative
  likely doesn't exist; confirm before anyone spends a lane on it.)
- **D5 — MAX77759 scope split.** Lean: keep charger/gauge/Type-C
  out of #5679 entirely (own Wave B/C lane, gauge before control);
  #5679 = S2MP + PD + framework. Alternative: fold gauge readout
  into #5679 since it's on a plain AP I2C bus.
- **D6 — Idle/power ambition for D1–D2.** Lean: plugged-in desktop,
  no rail/PD power saving until D2 exit; revisit with thermal lane.
  Alternative: early PD gating for camera/codec/TPU domains to cut
  heat. Cost of lean: heat; cost of alternative: gating domains
  whose transition primitive is unproven.

## 8. Remainder / unknowns register

ACPM IPC protocol + channel map for PMIC access; `cal_id`/`cmu_id`/
`need_smc` semantics; PD transition primitive and status semantics;
ABL-left-on rail/PD state and voltages (needs on-device readback
lane); `regulator-initial-mode` encoding; S2MPG12/13 register maps
(vendor source or mainline SEC MFD — licensing/provenance check
before copying tables); consumer map for the 25 non-always-on rails;
whether `hsi2`/`aoc` PDs being `disabled` in DT means fused-off or
merely unused. None of these block the framework/fixtures slice;
all of them block a driver that touches a rail or gates a domain.

Muse Spark
