# ath12k — Specification

> Status: **v0.1** — admission slice only (tracker #3721, slice 1).
> The crate exists, Linux's `ath12k_pci_id_table` is registered with
> the bus match table, and probe parks a matched function and
> refuses it with a latched diagnostic. No runtime profile is
> implemented: no BAR mapping, MSI, reset, DMA, firmware download
> or association, and nothing has run on silicon.
>
> Qualcomm ath12k Wi-Fi 7 driver for PCIe host-attached silicon.
> Adapted from Linux `drivers/net/wireless/ath/ath12k/`
> (BSD-3-Clause-Clear); see `LICENSES.md`.

## 1. Purpose & scope

**Owns (eventually):** station-mode bring-up of PCIe ath12k parts —
WCN7850 (`17cb:1107`) and QCN9274 (`17cb:1109`), exactly Linux's
`ath12k_pci_id_table` (`drivers/net/wireless/ath/ath12k/pci.c`).

**Owns (this slice):** the per-driver crate
(`drivers/wireless/ath12k/`, package
`narf-drivers-wireless-ath12k`), the PCI match, the per-chip tags
(`HwRev`, firmware directories from `hw_params.fw.dir` in Linux
`hw.c`: `WCN7850/hw2.0`, `QCN9274/hw2.0`), facade/workspace wiring,
and the park-and-refuse probe admission gate.

**Does NOT own:** the ath11k parts (QCA6390 `17cb:1101`, WCN6855
`17cb:1103`, QCN9074 `17cb:1104` — ath11k's, sharing none of
ath12k's HAL/DP layout), the shared Qualcomm code
(`narf-drivers-wireless-ath-core`), or — yet — any ath12k runtime:
register map, MHI, QMI, CE, HTC, WMI, DP and the station MAC are
later slices of #3721, each grounded in the Linux source it
mirrors. No register layouts or constants beyond the PCI ids land
before the slice that consumes them.

## 2. Hardware interface

### 2.1 PCI match (`hw.rs`, `pci.rs`)

`ALL_DEV_IDS` is exactly Linux's `ath12k_pci_id_table`: WCN7850
`0x1107` and QCN9274 `0x1109` under vendor `0x17cb`, registered
one `PciMatch` per id (`ath12k-wcn7850`, `ath12k-qcn9274`) from
the facade's `Stage::Subsys` initcall, mirroring ath11k. The
facade's `ath12k-module-only` feature leaves the ids unclaimed
for a future `ath12k.ko`; the module build itself is deferred
until the KABI binding lands, and the crate refuses the `module`
feature at compile time until then rather than producing a `.ko`
that claims nothing.

### 2.2 Probe admission (`pci.rs`)

Probe resolves the `ChipInfo`, evaluates
`validate_runtime_profile` (the ath11k admission gate's shape),
parks the function through ath-core's `qualcomm_pci::park` —
bus mastering and memory decode cleared, INTx disabled, verified
by readback — and then refuses it, latching
`(step, device id)` in `latched_diagnostic`. A PCI id and a
firmware directory alone are not a runtime implementation: an
unimplemented family must never reach BAR mapping, MSI
allocation, reset, DMA or firmware activation. A family is
admitted only when its complete profile lands, together with the
tables that profile consumes.

The WCN7850 also joins the bus `device_specific` reset table
(`bus/src/pci_reset_quirks.rs`, Linux `reset_qualcomm_wlan` in
`drivers/pci/quirks.c`), which was previously left out only
because no NARF driver bound the function; it was already in the
no-bus-reset list. QCN9274 has no such Linux entry and none is
invented here.

## 3. Testing

Fixture tests only (`src/ath12k/tests.rs`, kernel-test): the
match table registers exactly Linux's two ids, `ChipInfo` decode
accepts WCN7850/QCN9274 with their firmware directories and
refuses the ath11k ids (`1101`/`1103`/`1104`) and a wrong vendor,
and the admission gate refuses every family. Probe itself needs
a live function to park and is not exercised; QEMU emulates no
ath12k part.

## 4. Unverified until hardware

Everything past the match: parking a real WCN7850/QCN9274,
refinement of `HwRev` from the silicon version registers, and
the whole runtime stack as it lands. Matching a PCI id does not
establish a WLAN.
