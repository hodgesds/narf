# narf-drivers-wireless-iwlmei

CSME (Intel AMT) Wi-Fi link sharing for `narf-drivers-wireless-iwlwifi`: the
SAP client of the CSME firmware's WLAN client, ported from Linux
`drivers/net/wireless/intel/iwlwifi/mei/` (`main.c`, `net.c`, `sap.h`,
`iwl-mei.h`). It rides on the MEI host driver in `narf-drivers-platform`
(`mei.rs`, `mei_bus.rs`): HBM client DMA maps the shared area, the WLAN
client carries the signalling. iwlwifi calls the `iwl_mei_*` API in
`src/lib.rs`; CSME's ownership, RF-kill and connection events come back
through `MeiOps`. The MEI binding is x86_64-only; elsewhere the API only
caches, as Linux does without `CONFIG_IWLMEI`. See
`specification/spec.md`.
