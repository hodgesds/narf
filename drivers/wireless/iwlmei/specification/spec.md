# iwlmei — specification

## 1. Purpose & scope

Port of Linux `iwlwifi/mei` (v7.3-rc4): the host side of SAP, the protocol
by which iwlwifi and the CSME firmware's WLAN driver share one Intel NIC
(AMT remote management over Wi-Fi). Covered: the MEI client driver for UUID
`13280904-7792-4fcb-a1aa-5e70cbb1e865` (`iwl_mei_probe` / `iwl_mei_remove`),
the shared area (control block, four cyclic queues), the START handshake
(SAP v4, falling back to v3), every CSME notification `main.c` handles
(filters, AMT state, connection status, NIC owner, ownership reply /
taking / can-release, NVM, PLDR ack, ping), every host message it sends,
the netdev RX filter and DHCP TX copy of `net.c`, and the `iwl_mei_*` API
iwlwifi calls. Not covered: debugfs (`iwl_mei_dbgfs_*`) and tracepoints.

## 2. Assumptions

- One HECI interface and one iwlwifi device under CSME's scope (Linux:
  "iwlmei can't have several instances").
- The MEI host driver (`narf_drivers_platform::mei`) negotiates HBM 2.2
  and firmware grants `HBM_CAP_CD`; otherwise the DMA map fails with
  `-EOPNOTSUPP` and iwlmei does not bind (as in Linux).
- CSME is trusted to exist, not to be well-formed: every queue pointer and
  message length is bounds-checked before use.

## 3. Public interface

`src/lib.rs` (free functions over the one `Sap` instance `SAP`):

| NARF | Linux |
| ---- | ----- |
| `init()` | `module_mei_cl_driver(iwl_mei_cl_driver)` (x86_64) |
| `is_connected() -> bool` | `iwl_mei_is_connected` |
| `async get_nvm() -> Option<Box<Nvm>>` | `iwl_mei_get_nvm` (2 s) |
| `async get_ownership() -> Result<(), i32>` | `iwl_mei_get_ownership` (500 ms; retry in 60 s) |
| `async pldr_req() -> Result<(), i32>` | `iwl_mei_pldr_req` (3 × 500 ms) |
| `alive_notif(bool)` | `iwl_mei_alive_notif` |
| `set_rfkill_state(hw, sw)` | `iwl_mei_set_rfkill_state` |
| `set_nic_info(&mac, &nvm_mac)` | `iwl_mei_set_nic_info` |
| `set_country_code(u16)` | `iwl_mei_set_country_code` |
| `set_power_limit(&[u16; 10])` | `iwl_mei_set_power_limit` |
| `register(Arc<dyn MeiOps>)` / `start_unregister()` / `unregister_complete()` | same names |
| `set_netdev(Option<Arc<dyn MeiNetdev>>)` | `iwl_mei_set_netdev` |
| `rx_filter(&[u8]) -> RxHandlerResult` | `iwl_mei_rx_handler` on an Ethernet frame |
| `tx_copy_to_csme(&[u8])` | `iwl_mei_tx_copy_to_csme` on the outgoing Ethernet frame |
| `host_associated(&ConnInfo, Option<&CollocInfo>)` / `host_disassociated()` | same names |
| `device_state(up)` | `iwl_mei_device_state` |

`MeiOps` is `struct iwl_mei_ops` (`me_conn_status`, `rfkill`,
`roaming_forbidden`, `sap_connected`, `nic_stolen`); `MeiNetdev::xmit` is
the `dev_queue_xmit` of frames CSME sends. Errors are negative errnos
(`errno::*`). `ConnInfo`, `CollocInfo`, `Nvm`, `akm::*`, `cipher::*` are
`iwl-mei.h`'s types and values.

`shmem::SharedArea` supplies the shared DMA area's byte length (`len`),
`is_empty` (defaulting to `len() == 0`), bus address and checked read/write
accessors. Queue admission still requires the complete SAP layout.

## 4. Invariants

- No `MeiOps` call, MEI send or netdev transmit happens with iwlmei's state
  lock held; ops are never called twice concurrently and must not call
  back into iwlmei.
- `rx_filter` never blocks: it copies into the host-to-ME data queue and
  leaves the CHECK_SHARED_AREA to the client task.
- At most one CHECK_SHARED_AREA per 100 ms; a message queued while
  throttled is signalled when the throttle ends.
- Without a bind every call only updates the cache; the cached state is
  replayed when AMT reports enabled (`iwl_mei_set_init_conf`).
- The shared area is freed only after a successful unmap; firmware that
  may still write it keeps it allocated.

## 5. Architecture notes (x86_64, aarch64)

The protocol, queues and filters are architecture-neutral and build
everywhere. `src/bind.rs` and the `narf-drivers-platform` dependency are
`cfg(target_arch = "x86_64")` (the HECI function exists only on Intel
PCHs, and the MEI driver is x86_64-only). On aarch64 nothing binds.

## 6. Dependencies

`narf-lib` (locks, `Readiness`), `narf-scheduler` (client task, bounded
waits), `narf-time`; x86_64: `narf-drivers-platform` (`mei`, `mei_bus`).
Used by `narf-drivers-wireless-iwlwifi` (built-in only; the loadable
`iwlwifi.ko` does not link it, i.e. behaves as Linux without
`CONFIG_IWLMEI`).

## 7. Stage assignment

Stage 5 (Silicon): CSME link sharing on Intel laptops with AMT.

## 8. Open questions

- Linux's `iwl_mei_rx_filter_eth` compares 14 bytes
  (`compare_ether_header`) against a 6-byte MAC; ported as is.
- CSME firmware behaviour (grant timing, which SAP version a platform
  runs, link protection policy) is not observable from source; untested
  on hardware.
- debugfs controls are not ported.
