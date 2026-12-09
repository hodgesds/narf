# EDAC memory-controller drivers

## 1. Purpose and scope

`edac::amd64` and `edac::igen6` register memory controllers with the EDAC
core (`narf_memory::edac`) and count the memory errors that the
machine-check poller (`narf_arch::x86_64::mce_core`) finds. They follow
Linux's `drivers/edac/amd64_edac.c` (the family 17h+ UMC path) and
`drivers/edac/igen6_edac.c` (`adl_cfg`). `mce` runs the poll loop and the
default notifier.

## 2. Assumptions

- AMD: node 0's root complex is `0000:00:00.0` and carries the SMN
  index/data pair; client parts are single-node.
- Intel: the host bridge `0000:00:00.0` is an `adl_cfg` device and its
  MCHBAR is enabled.
- Memory errors arrive as machine-check records (SMCA UMC banks on AMD,
  memory-class MCA codes on Intel). Without CMCI they are found by polling.

## 3. Public interface

```rust
pub mod mce {
    pub fn init();          // Stage::Arch: default notifier + mce_core::init
    pub fn late_init();     // Stage::Late: queued records, then the poll task
}
pub mod edac {
    pub mod amd64 {
        pub fn per_family_init(fam: u32, model: u32, f3_device: u16) -> Option<Pvt>;
        impl Pvt {
            pub fn hw_info_get(&mut self, smn: impl Fn(u32) -> Option<u32>);
            pub fn has_memory(&self) -> bool;
            pub fn ecc_enabled(&self) -> bool;     // umc_ecc_enabled
            pub fn csrow_nr_pages(&self, umc: usize, csrow: usize) -> u64;
            pub fn mc_desc(&self, dev_name: &str) -> McDesc;
        }
        pub fn calculate_cs_size(mask: u32, cs_mode: u32) -> u32;
        pub fn decode_umc_error(node: u32, rec: &McRecord) -> Option<String>;
        pub fn init();      // Stage::Device: probe node 0
    }
    pub mod igen6 {
        impl Imc {
            pub fn dimm_config(&mut self) -> Result<Vec<DimmDesc>, ()>;
            pub fn register(&mut self, dev_name: &str) -> Result<(), ()>;
        }
        impl Pvt { pub fn handle_ecclogs(&self) -> usize; }
        pub fn init();      // Stage::Device: probe the host bridge
    }
}
```

amd64: `mc0` is registered only when every initialised UMC reports ECC
(`UMC_CAP_HI[30]`); layers are chip select (4) × channel (`max_mcs`), DIMM
sizes come from the chip-select masks, and the controller name is
`F<fam>h_M<model>h`. A UMC-bank error with extended code 0 is counted
against `(SYND[2:0], IPID[31:20])`. There is no address translation
library, so page and offset are 0 and the message is "Cannot decode
normalized address", as in Linux without `amd_atl`.

igen6: a controller is registered only when `CAPID_E` leaves IBECC fused in
and `IBECC_ACTIVATE` is set; otherwise `edac/mc/` stays empty, which is the
usual client (NUC12) case. Layers are channel (2) × slot (2), DIMM labels
`MC#<m>_Chan#<c>_DIMM#<d>`. A memory-class machine check reads and clears
every controller's `ECC_ERROR_LOG`, translates the address down to channel
and sub-channel and counts it.

## 4. Invariants

- No controller is added while ECC is off.
- Decoders run in task context, after a poll returned (never in the poll's
  interrupt context).

## 5. Architecture

x86_64 only.

## 6. Dependencies

`narf_arch` (mce_core, smca, cpuid), `narf_memory` (edac, ioremap),
`narf_bus` (devices, ecam, amd_smn), `narf_time`, `narf_scheduler`.

## 7. Stage assignment

Stage 5 (Silicon).

## 8. Open questions

- The pre-Zen DCT path, multi-node AMD systems, AMD GPU nodes and the
  non-ADL igen6 configurations are not ported.
