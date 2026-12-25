# iwlwifi — Specification

> Status: **v0.5** (Gen2 AX200/AX201 and Gen3 AX210/Bz/Sc station
> profiles, AP, P2P and WoWLAN; target hardware validation pending).
>
> GPL-2.0-or-later driver for Intel PCIe wireless host controllers
> (AX200 / AX201 / AX210 / AX211 / AX411, Bz/BE200 and Sc/BE211).
> Adapted directly from Linux `drivers/net/wireless/intel/iwlwifi/`
> source.

## 1. Purpose & scope

**Owns:** Bring-up and operational control of Intel AX2xx/BE2xx-class
radios. Implements `narf_net::Interface` and
`narf_wireless::WirelessNetIface`.

The Gen3 runtime covers AX210/Bz/Sc transport initialization and an MLD
station profile. Exact CC/Qu/QuZ API77 Gen2 bindings use native deferred
provisioning and a station netdev (§3.17); their PHY, security and offload
profiles are §§3.18–3.45. Software tests do not establish hardware
acceptance for either path.

**Does NOT own (any stage):** mac80211-equivalent stack,
802.11 frame parsing/building (lives in `narf_net`), regulatory
domain handling.

## 2. Hardware Interface

### 2.1 CSR (Control / Status Registers)
Directly mapped at the base of BAR0. Used for device reset,
interrupt masking, and gating firmware loading.

### 2.2 PRPH (Peripheral Window)
Indirect access via `HBUS_TARG_PRPH_WADDR` / `_RDAT` / `_WDAT`.
Reaches the internal peripheral register file.

### 2.3 DMA Rings
- **RX**: Fallback RFH queue 0 in coherent host RAM, plus optional
  additional RFH rings (§§3.50/3.52). The retained `Device::pump` workers
  (`device.rs` for Gen3, `mvm_device.rs` for Gen2) drain them through the
  common bounded step (§3.2).
- **TX**: TFH scheduler rings. Queue 0 carries host commands; management
  and data use their own per-station/TID queues (§3.9, §3.15, §3.31).

### 2.4 Host Commands (HCMD)
Communication with the firmware uses a Group-Command-Version
addressing scheme. Commands (e.g., `SCAN_REQ_UMAC`) are enqueued
as TFDs with a specific command header.

### 2.5 ALIVE Handshake
After making boot DMA visible and enabling DMA/interrupts, the runtime
publishes the context and IML addresses and sets `CSR_AUTO_FUNC_BOOT_ENA`.
It must then release the embedded CPU: AX210 writes `UREG_CPU_INIT_RUN=1`
through the 32-bit UMAC peripheral window at `0xd05c44`; Bz/Sc writes
`CSR_FUNC_SCRATCH=0x01010101` before setting `CSR_GP_CNTRL.ROM_START` (bit
7). Both control-register updates preserve existing ownership, clock and
access bits. Automatic function boot alone does not release the CPU.
The same sequence applies after a transport restart.

The driver waits asynchronously for the DMA-delivered `ALIVE` notification
(status `0xCAFE`) with a bounded timeout. Exact register order, address
width and preservation of existing control bits have software regressions;
successful ALIVE and subsequent radio operation still require silicon
validation. Reference: Linux
`pcie/gen1_2/trans-gen2.c::iwl_trans_pcie_gen2_start_fw` and
`pcie/ctxt-info-v2.c::iwl_pcie_ctxt_info_v2_kick`.

### 2.6 Post-init runtime configuration

After `INIT_COMPLETE` and NVM/antenna discovery, the live station runtime
sends Linux's BT coexistence defaults (`BT_CONFIG` v6: network coexistence,
MPLUT and high-band retention), the PCI-profile-specific
`SOC_CONFIGURATION` v2, the thermal init commands (§3.102), and
`POWER_TABLE` v7 with device power save
enabled under the default balanced power scheme (§3.90).
Sc uses integrated-device flags, low-latency XTAL, a 12,000 µs stabilization
latency and 2,500 µs LTR delay; the discrete BE200 configuration keeps the
discrete flag and has no integrated LTR delay. Unknown PCI profiles or
command versions fail initialization instead of choosing defaults from the
RX descriptor format. Recovery replays these commands before recreating
the station interface. RX queue zero is configured by the boot context;
source-advertised additional RX rings and RSS use §§3.50/3.52, with per-ring
key/replay/reorder and all-ring retirement ownership.

The base Sc station profile is a single station with Open/WPA2-PSK or
WPA3-SAE security, 2.4/5 GHz, and legacy/HT/VHT operation up to 80 MHz.
Gen2's separate §§3.17–3.19 profiles implement legacy20 and WMM/HT20/SISO
Open/WPA2 station operation with distinct emitting-program qualifications,
extended by §§3.33–3.45. Sc HE20/40/80 is §3.49; the qualified Gen2
continuation is §3.44. Native 6GHz/EHT/320MHz is §§3.63–3.65 and §3.67, the
non-AP MLD §3.66, AP §§3.68–3.71, P2P §§3.72–3.79 and Gen2 WoWLAN §3.80;
non-WoWLAN system suspend/resume is §3.29. None of these native paths
establishes physical acceptance of the enabled software profiles.

## 3. Public interface and stage progression

**Validation status.** Native software (QEMU) acceptance covers the station
profiles in §§3.0–3.62, the admitted non-MLO EHT, 320MHz and 6GHz scopes
(§§3.63–3.65, §3.67), the single-link non-AP MLD baseline (§3.66) and the
legacy20 AP owners for Sc/Bz/API89 and API77 (§§3.68–3.71). Three scopes are
implemented and listed in `research/implemented-pending-validation.tsv`:
multiple active MLO links (`mlo`, §3.66), bounded P2P DEVICE/GO/CLIENT
(`p2p`, §§3.72–3.79) and Gen2 WoWLAN (`wow`, §3.80); those rows record the
current test state, including P2P kernel tests failing on x86_64. GO
CTWindow/OPPPS setters use the beacon-template NoA attribute (§3.79); richer
P2P PHY modes and concurrent data roles remain unadvertised. Physical
measurements, signed board/deployment programs and per-device
RF/power/interoperability acceptance remain separate for every profile.

**Build forms.** The `narf-drivers-wireless-iwlwifi` crate builds built-in
(default `builtin` feature, registered through the `narf-drivers-wireless`
facade) or as a loadable `iwlwifi.ko` (`--no-default-features --features
module`, `src/iwlwifi/module/`). The module claims every PCI ID of the
built-in table and runs the same transport, firmware and Gen2/Gen3 station
code: firmware boot, scan, association with the in-driver supplicant, the
data path and link loss. It takes its regulatory domain from the kernel
through the `narf_wireless_regdomain` KABI. Monitor capture and
injection are carried (§3.112/§3.113, through the KABI monitor-TX hook
`narf_netif_monitor_enable_tx`). AP, P2P, scheduled
scan, MLO further links, roaming, WoWLAN/D3, system PM and BIOS SAR/PPAG
are built-in only.

- **Stage 1**: PCI match table.
- **Stage 2**: CSR/PRPH mapping + APM init + ucode header parsing.
- **Stage 3**: Owned Gen3 firmware loading and DMA ALIVE handshake. Gen2
  context-v1/RFH/TFH and retained API77 MVM boot ownership are implemented;
  MVM station context/security/netdev ownership is integrated; firmware recovery and
  system suspend/resume are §3.29.
- **Stage 4**: Interface traits, IPC ring integration, background
  RX/TX pumps, and the MLD station scan/association/data implementation.
- **Stage 5 (In progress)**: First hardware boot/ALIVE, firmware init,
  scan, station association and IP-traffic acceptance. Software tests
  exercise these contracts without emulating the Intel radio.

### Native deferred firmware admission

`probe` retains the exact accepted BDF/device/current PCI cap before initial
parking and schedules the same startup owner; it does not resolve firmware during
Stage::Device. Executor-time resolution follows the normal Stage::Late firmware
scan. Retry remains closed in Parking until the initial command-register
readback succeeds; a concurrent caller cannot race that transition. `provision_state()` reports Parking/Parked/Starting/Ready/Failed, and
`provision().await` requires `trusted_net_authority` and retries newly staged inputs only while Parked.
The probe runner drives background provisioning via `drive_scheduled` across 120 attempts with 500 ms intervals.
Missing authority, missing images or invalid source/container inputs leave the same binding parked;
cancellation while waiting for its async mutex cannot consume an attempt. Initial
parking failure, or failure/cancellation after the first firmware/runtime startup
attempt, remains terminal without reconstructing a native owner.

Before Sc asset lookup, the same retained owner maps BAR0 once with bus mastering
still disabled and reads actual `CSR_HW_REV` and `CSR_HW_RF_ID` inside current PCI
capability invocations. This bounded identity discovery grants no firmware, DMA,
interrupt or station admission. Missing assets retain that same mapping and Parked
owner. The native Sc ladder contains only the discovered MAC/RF/step pairing:
Sc A0 with WH-b0, FM-b0, FM-c0 or GF-a0. GF firmware uses the source's fixed A
suffix; unsupported MAC steps, RF pairings and CDB/GF4 variants fail closed. A
different installed RF image can never satisfy an absent matching image. These
names do not widen the exact firmware-command gates or the WH c103 composition
evidence below. Gen2 independently selects its exact discovered §3.17 profile.

Within that exact pairing, highest-present-image semantics remain exact:
absent APIs may fall through, while a present invalid image fails. Registry
lookup and bounded firmware/sibling-PNVM byte copies occur inside current registry
and blob `Cap::invoke` operations. All TLV parsing uses owned copied bytes; no
borrowed registry view escapes invocation. Source epochs are checked again before
starting the actual native `Hardware`/`Device` lifecycle. The selected raw Sc
identity is checked again before that transition and retained by `Hardware`;
initial start and restart recheck it before enabling bus mastering or publishing
boot DMA. A changed identity cannot reuse the previously selected image.
Optional external PNVM
retains its existing firmware/SKU requirement; unsupported command/profile gates
remain unchanged. The native Gen2 interface composes the retained boot, scan,
peer, qualified-power and station owners separately as specified in §3.17.

The retained startup stores the exact initialized `Arc<Device>` before pump/netdev
publication, and the wireless registry receives that same Arc. Missing host policy
retains the previous receive/firmware behavior; active scan and association still
bootstrap authenticated policy and fail closed. Real signed registry fixtures cover
assets staged after the first attempt, a cancelled pre-attempt waiter, exact
firmware/PNVM copies, present-invalid ladder refusal, and actual PCI/source epoch
revocation before deliberately invalid ECAM or native startup publication. Native
backed-MMIO/real-registry regressions additionally cover several RF images present,
missing exact-image staging, exact sibling PNVM selection, MAC/RF/step/CDB refusal,
identity changes and revoked current PCI authority. Inert image headers remain in
a test-only registry namespace and never shadow production firmware. The
minimal test TLV contains no executable firmware and never crosses a valid native
PCI boundary.

### 3.0 Sc station composition evidence

The retained Sc c103 profile composes the real post-INIT `Device` owner,
NVM/runtime configuration, passive scan, `Connection` authentication and
association, Open/WPA2-PSK controlled port, pairwise/group-key receipts, IPC,
native TFH TX/RFH RX, the kernel DHCP client and exact Ethernet/IPv4 traffic in
both directions against a legacy 2.4-GHz AP. The independent firmware-side
fixture reacts only after descriptor and doorbell publication, validates packed
TFH extents and command versions from the pinned Sc WH c103 metadata, and
returns correlated receipts
through actual posted RFH buffers. The shared AP validates M2/M4 MICs and replay
counters; its DHCP server validates DISCOVER/REQUEST and all lease terms.
Observations read the actual retained DMA body and published descriptor slot,
check addresses against the owning allocation, and derive the observed byte
extent from the DMA descriptor. Encoder source buffers cannot substitute for
these reads. A separate regression rejects unwritten slots and mismatched
device addresses and proves that snapshots reflect the actual DMA contents.
Firmware CCMP encryption/decryption is modelled, with native protection flags,
installed-key identity and host RX packet-number checks retained.

The EAPOL envelope accepts protocol versions 1–3, including IEEE 802.1X-2010
version 3 emitted by the shared AP. This outer byte is distinct from the exact
negotiated AKM's EAPOL-Key descriptor version. Replies retain the received
protocol version; MIC verification authenticates it. Independent vectors reject
unknown envelope versions, wrong descriptors and protocol-byte MIC tampering,
and prove that valid M3 retries do not reinstall keys.

The owner publishes physical carrier separately from administrative link state:
carrier remains down until association and, for WPA2, the terminal M4 TX receipt.
Disconnect and failure close it before teardown. Public association and active
scan retry the shared signed regulatory bootstrap, so policy staged after an
early probe failure is usable without another driver's initialization. A
private explicit model policy enters the same complete association owner; tests
never install a permissive global policy or bypass firmware MCC intersection.

Composition regressions withhold the M4 receipt and cancel its waiter, proving
closed IP admission and retained queue/TX DMA. A cancelled queue-removal wait
retains command and queue ownership; a mismatched correlated receipt fails the
transport without releasing them. Successful disconnect requires all native
queue/peer/link/PHY receipts and leaves no station queues or pending commands.

This fixture starts after firmware-ready and installs the ordinary `send_frame`
and common `Device.step` network seams without spawning a permanent worker.
It does not substitute for the separately tested one-shot capability publication,
native firmware/bootstrap/restart or interrupt ownership contracts. Physical
acceptance still requires Sc firmware/PNVM/NVM/platform power and regulatory
acceptance, boot/ALIVE and MSI/RFH/TFH operation, scan and Open/WPA2 association,
real CCMP, DHCP/bidirectional IP, and disconnect/failure/recovery on hardware.
These tests do not admit Ty/So/Bz firmware tables; those use the separate
exact API89 and BzB0 core103 profiles in §§3.57–3.58. Gen2/MVM native
publication is specified separately in §3.17.

### 3.1 Native PCI and current authority

Probe reserves one PCI function, leaves repeated owned-BDF dispatch untouched,
and parks additional candidates. It clears inherited bus mastering and memory
decode and verifies INTx disabled before BAR sizing, maps BAR0 with Device
attributes, then verifies decode enabled with bus mastering still off. Unsupported
Gen2 identities outside the exact CC/Qu/QuZ API77 profiles remain parked.
The old FH diagnostic object never publishes a synthetic station identity;
accepted Gen2 devices use the retained native context-v1 path in §3.17.

Every native CSR/PRPH-window dword read/write executes inside `Cap::invoke` and
checks the complete aligned BAR extent. Revoked/invalid reads return the gone
sentinel and writes do nothing. RX publication/draining, host commands and data
submissions check current authority before mutating device-visible ownership.
PCI bus-master transitions require command readback. MSI-X mapping, configuration
and enable/disable also execute inside invocation; if revocation prevents proving
interrupt delivery disabled, teardown retains the vector reservation. These checks
prove current-operation admission, not atomic exclusion of concurrent revocation.

The diagnostic `PollingAliveSink::new(region,cap)` uses bounded scheduler polling,
rejects gone/revoked reads and requires its observed status; an interrupt bit alone
cannot manufacture a successful ALIVE. The live Gen3 path still requires the exact
DMA notification and supported command versions described above. Real object-table
revocation fixtures exercise native dword bounds and actual RX/command/data queues.

### 3.2 Shared synchronous/asynchronous runtime progress

Ordinary TX has one retained packet and a two-second credit deadline per access
category, with the four IPC consumers owned by device state. The common bounded
step drains RFH completions first and attempts at most one packet per category.
Lack of credit keeps the original packet and sequence number; no async task holds
the state mutex while waiting for ordinary TX credits. Closed carrier, disconnect
and recovery clear pending and queued packets before later station admission.

EAPOL/key replacement and receive-aggregation commands retain a complete,
driver-owned future. Both executor polls and synchronous network drains poll the
same future before attempting device-state access. A dropped external waiter
does not drop firmware/DMA/key ownership, and unrelated control operations return
Busy while another caller owns state. Key work remains exclusive until terminal
completion; errors fail the transport and close carrier. Existing TX drain,
key-install completion, RX discard and replay-reset ordering is preserved.

Each hardware Activity wait yields at least once, including when its IRQ/timer
is already ready, so one retained-future poll cannot loop indefinitely through a
continuous IRQ stream. The pump re-enters common progress on IPC/control wakes.
Roam closes packet admission before replacing the previous peer/queue/key owner;
a failed old disconnect prevents a new association until transport recovery.

Disconnect publishes down before waiting for control work and repeats the close
after acquiring device state, serializing with association/roam up publication.
The Sc composition fixture holds control/state to interleave that early close
with the old authorized publisher, then drives actual teardown receipts and
checks cached BSSID/carrier closure before another progress poll can repair it.
Disconnect waits for an in-flight association's state owner rather than
returning Busy: socket-owner release invokes teardown once outside the normal
netlink operation reservation. The actual `NETLINK_URELEASE` regression closes
a unique registered fixture socket while native M4 is unacknowledged, confirms
the spawned autodisconnect worker stays retained, releases that exact DMA
receipt and requires complete peer/queue teardown with IP admission closed.
The test stages only private cfg80211 owner metadata; regulatory admission,
RSNA, native queues and teardown execute through the existing real owners.

Tests cover retained waiter cancellation, bounded pending-packet retries, and
actual Device.step over RFH/DataQueue completions: a full TX queue still delivers
RX, validated credit resumes the exact pending packet, disconnect clears queued
data, and an independent WPA2 M1 advances through a retained EAPOL TX receipt
using synchronous drains after its async waiter is dropped. These are software
ownership regressions and do not emulate radio or establish silicon acceptance.

### 3.3 One-shot interface publication

Publication claims the device once before changing IPC endpoints. Missing or
revoked network authority, an occupied interface name or capability-registry
failure rejects startup while every new channel remains private. Successful
capability registration is required before ACTIVE, the kernel netdev and workers
appear. No later fallible step releases that published ownership. Repeated calls
fail before replacing the live RX/TX endpoints; a failed attempt requires a fresh
device owner. Real-cap revocation/missing-authority, duplicate-call and
post-staging registry-failure fixtures exercise the actual publication entry
without publishing an interface or worker.

### 3.4 Retained 22000 / API77 MVM boot

A separate Gen2 owner implements the context-v1 transport for exact AX200
2723 and AX201 02f0/43f0/a0f0 MAC/RF profiles. It selects Linux's CC/Qu/QuZ
firmware prefix from discovered identity and requires API77 and the negotiated
ALIVE6/NVM4 command profile. The retained legacy station continuations in
§3.11–3.16 cover qualified active-link, MLME, rates, native WPA2 keys and
encrypted packets. The native §3.17 interface composes PCI publication,
workers, beacon-loss monitoring and local receipt-fenced retirement. Over-air
leaving deauthentication is §3.25 and recovery is §3.29. The passive-scan owner
creates its own idle MAC context but does not authorize station data.

The transport retains its 1792-byte context, all LMAC/UMAC/paging sections,
command ring and Qu RFH allocations. Context-v1 uses 8-byte page-address/tag
free entries and 4-byte low12-ID completions. TX uses the 20-byte v9 command
and DWORD byte counts; RX MPDUs use the separate 48-byte v1 envelope.
Mappings are checked for alignment, tag bounds and 4GiB self-load boundaries.
It does not borrow the Gen3 IML/scratch bootstrap.

Gen2 native preparation has a one-shot phase before the first register
operation. BME stays verified off through ownership/reset, protected
persistence handling, integrated forced-gating or discrete AX200 BISR,
L0s/clock workarounds, firmware PHY configuration and shadow registers.
Actual interleaved PRPH apertures and 20-bit/width-encoded addressing are
used throughout. Retained context publication precedes ROM LTR programming
and CPU release. ALIVE6's packed extent is checked, then unified NVM init
requires INIT_EXTENDED_CFG(NVM), NVM_ACCESS_COMPLETE and INIT_COMPLETE.
Nonzero SKU does not select the Gen3 external PNVM sequence.

`mvm_boot::Owner` retains the exact transport and firmware sections through
NVM/antenna discovery, BT coexistence, exact PCI SoC latency, continuously
awake device power. Scan configuration is deferred until the scan owner has
confirmed DQA and current LAR prerequisites. Missing command versions/capabilities
fail before boot publication. It exposes identity only after all correlated
firmware receipts. Failed or dropped initialization cannot reset/retry that
owner; transport stop/fence/quarantine rules govern later destruction.
Configured boot is distinct from an authorized station or a usable netdev.

Kernel fixtures drive the actual owned RFH/TFH paths through ALIVE/NVM and
post-init command receipts, cancellation and duplicate-retry rejection.
Independent literal register/descriptor fixtures check context queue units,
PRPH apertures, TXv9/byte-count and RX48 geometry. These are software ownership
checks, with physical radio validation still pending.

### 3.5 Secure association and rekey entropy

Protected association obtains its SNonce from the fallible guarded hardware
entropy API before station firmware mutation; Open association needs no sample.
SAE uses the shared fallible Commit API and propagates unavailable entropy.
Pairwise rekey samples a fresh SNonce before replacing its pending candidate,
active PTK or replay state. Repeated M1 uses the retained response without
resampling. Partial failing samples remain private and are zeroized. Independent
key/replay fixtures cover failure, retry and cached retransmission; no timing
seed is admitted for production nonces.

### 3.6 Retained MVM passive-scan lifecycle

The configured MVM boot owner scans through the same retained RFH/TFH resources.
Its profile is selected from actual API77 AX200/AX201 firmware metadata: MLD MAC
configuration, reduced SCAN_CFG5 and scan15. DQA enable is conditional on the
firmware capability; the installed CC/Qu/QuZ images do not advertise it. The
legacy MAC_CONTEXT command is not substituted for the advertised MLD MAC API.

Before first scan, correlated receipts establish the idle MLD BSS-STA with the
52-byte MAC_CONFIG payload, disabled beacon filtering, SF_INIT_OFF when not
offloaded, a real 208-byte inactive LINK_CONFIG with PHY_INVALID and continuously
awake MAC power. MAC0 and link0 therefore exist before scan uses reference0.
No active PHY binding, peer, key or ordinary TX queue is implied. Missing or
unsupported command/profile envelopes fail before preparation publication.

When both EXT-NVM and firmware enable LAR, each scan first queries the current
NVM/default regdomain using `ZZ` and the supported current-source selector. MCC
v3/v4/v8 extent, status and count are checked. Current MCC is queried again on
later scans; an earlier successful scan grants no lasting channel permission.
MCC receipts precede SCAN_CFG and MAC/link preparation. The query chooses no
country and grants no host transmit authority.

Each scan also snapshots the existing trusted regulatory registry, whose native
binding installs a signed deployment policy. Missing policy, unsupported NVM
channels or absent complete 20MHz rule coverage fail before preparation I/O.
Host policy and current firmware LAR both apply. DFS remains strictly passive;
no probe template, host TX power or platform power/SAR policy is synthesized.

SCAN_REQ14..16 encode the band in the channel record's band byte; versions17+
move it to flags and use that byte for PSD. The actual API77 scan15 path uses
the former layout. Every request uses firmware slot0 with FORCE_PASSIVE. Both
the command receipt and exact UID0 successful terminal notification are required
before reopening the slot or replacing cached BSS records. Cancellation,
timeout, malformed terminal or preparation error keeps the owner closed.

RX48 frames require checked CRC/security/fragment/header extents, native
TA/BSSID/RA, a requested channel and bounded singleton SSID/RSNE/channel IEs.
Original AP IE and RSNE bytes are retained unchanged. Work per poll and BSS
cache size are bounded. Actual RAM/RFH/TFH fixtures cover native prerequisite
receipts, optional DQA, current LAR denial/requery, completion before ACK,
cancellation at each published prerequisite and successful scan reuse. Local
policy fixtures use the same private admission path without global mutation.
Native Rust tests verify fixed MAC/link/SF/power/MCC and versioned-channel
wire vectors alongside receipt, policy and ownership invariants.

These passive contracts do not authorize station TX. The retained power,
active-link and bounded authentication continuations are specified in §§3.11–3.13;
association, rates, keys and controlled port are §§3.14–3.16. Native publication
composes these owners in §3.17. Qualified Block-Ack is §3.19; recovery and
system PM are §3.29.

### 3.7 Retained inactive API77 PHY context

`mvm_boot::Owner::prepare_inactive_channel(channel)` prepares one 20 MHz
PHY context attached to the existing inactive MAC0/link0. Its channel must
be present in retained NVM, covered by the current authenticated host receive
policy and permitted by a newly queried firmware MCC when LAR is active.
The same optional-DQA/idle-MAC/link prerequisites used by passive scans remain
owned by this owner. No scan request is published by this operation.

CC/Qu API77 firmware omits `PHY_CONTEXT_CMD` from its version table; following
Linux this selects command v1. `ULTRA_HB_CHANNELS` selects its exact 40-byte
channel-v2 form, otherwise its channel-v1 form is 36 bytes. Antenna masks come
from NVM and the RX chain count follows those masks. The existing Gen3 32-byte
PHY encoder is not used. Actual API77 advertises RLC_CONFIGv2, so the owner
sends its 32-byte NVM RX-chain command after PHY ADD and before inactive
LINK_CONFIG binding. Absent/older RLC stays in the PHY command; v3+ delegates
RLC to firmware, as Linux specifies. Every required command must receive its
correlated native acknowledgement before
`Phase::ChannelPrepared` is observable.

`release_inactive_channel()` receives an explicit inactive unbind receipt
before sending PHY REMOVE. Only the final correlated receipt reopens scan or
channel preparation. Failure and cancellation at every publication boundary
keep the phase closed and preserve the retained transport/DMA policy. These
helpers never activate the link, allocate a station packet queue, install a
peer/key or authorize transmit. Qualified station continuation is separate in
§3.11–3.17; BA is §3.19 and recovery §3.29.
Fixed source-cited Rust wire fixtures cover complete PHY
and link/RLC payloads, both channel formats, both bands and each antenna mask.

### 3.8 Retained TX-disabled API77 AP peer

`mvm_boot::Owner::prepare_ap_peer(bssid)` reserves the sole AP peer only after
`ChannelPrepared`. The BSSID must be a distinct unicast identity from the retained
scan cache, with ESS capability and the same channel as the still-owned inactive
PHY. Retained NVM antenna/channel identity and a fresh authenticated host receive
policy are mandatory. When firmware/NVM enable LAR, the owner re-queries MCC and
checks its current receive permission before peer publication; it does not
recreate or activate the already-bound MAC/link.

The captured CC API77 table advertises legacy long-group `ADD_STA` command12 /
response2 and `REMOVE_STA` command2 / response0. Both version pairs are
checked exactly before any publication. It does not advertise MLD `STA_CONFIG`.
Only this explicit legacy profile is admitted. As Linux `sta.c` specifies for
new-RX hardware, ADD uses the packed 48-byte `iwl_mvm_add_sta_cmd` body; version12
repurposes its MAC-context word as LMAC identity without changing that size.
The exclusive single-peer owner reserves station0/MAC0/LMAC0, sets both the
`STA_FLG_DISABLE_TX` flag and its update mask, disables all aggregation TIDs,
and leaves class-auth/association, AID, queue mask, keys, BA and UAPSD clear.
No packet queue is allocated. A precise four-byte response with low-byte
`ADD_STA_SUCCESS` is required before `PeerPrepared` or `prepared_ap_peer()`
metadata can be observed; a generic empty ACK cannot substitute for that status.

`release_ap_peer()` issues the four-byte `REMOVE_STA` body for the retained
station0 and requires its correlated native empty ACK before clearing peer
ownership. The PHY remains `ChannelPrepared`; a separate acknowledged inactive
PHY release must still unbind/remove it. Peer identity is reserved before the
first MCC/ADD wait and survives failure or cancellation. Dropped preparation
or removal stays in its in-progress phase, rejects retries, and prevents scan
or PHY release. Any malformed, foreign or failed receipt makes the owner
terminal while retaining its peer and transport/DMA teardown policy.

Fixed Rust vectors based on the documented `sta.h` contract check the complete
ADD/REMOVE layouts and the disabled-transmit flags. Native RFH/TFH fixtures
check status/command identity, fresh MCC denial, acknowledged peer reuse,
invalid profile/BSSID/NVM/policy rejection and cancellation at MCC, ADD and
REMOVE publication. An authored Rust TLV input explicitly selects the peer,
queue and power command versions for the API77 model and drives the production
version checks. It makes no claim about a particular installed firmware image.
This is a firmware table-ownership prerequisite, with the link inactive and
transmit disabled. The subsequent management-queue owner is specified in §3.9.
Later qualified power, active-link and authentication stages are specified in
§§3.11–3.13. Association, rates/keys/security and native publication are
§§3.14–3.17; BA is §3.19 and recovery §3.29.

### 3.9 Retained API77 management queue

`mvm_boot::Owner::prepare_management_queue()` requires the existing acknowledged
TX-disabled station0 and inactive PHY, then reserves the sole management-queue
operation before its first await. Actual CC API77 advertises
`SCD_QUEUE_CONFIG_CMD` group5/command0x17 command3/response2. Other command or
response profiles fail before allocation/publication. Linux TVQM maps management
traffic to TID15; the existing native `Hardware`/`DataQueue` backend allocates
the 128-entry Qu TFH ring and byte-count buffer and retains both before their
addresses enter the 36-byte ADD command. Only the exact eight-byte firmware
allocation response permits `ManagementQueuePrepared` and
`prepared_management_queue()` metadata. Queue0, out-of-range IDs, failed flags,
malformed extents and duplicate active identities are rejected by that backend.

The queue has no public packet-submission surface. Its existence does not
activate the link, clear `STA_FLG_DISABLE_TX`, install power/SAR/rate/key policy
or authorize radio transmission. Passive receive policy, including NO_IR,
continues to permit the inactive PHY/disabled-peer/queue prerequisites.

`release_management_queue()` requires the same station0/TID15 binding and an
actually idle native queue, sends the complete v3 REMOVE union and waits for
the documented API-v2 eight-byte `iwl_tx_queue_cfg_rsp` before releasing queue
DMA. The response must identify that exact queue and have zero failure flags
and reserved bytes; its ADD-only initial-write-pointer field is not adopted
during retirement. An empty status-less receipt cannot prove successful
retirement and remains a terminal error. Only successful
retirement returns to `PeerPrepared`; peer removal and PHY release cannot
proceed while the queue operation or identity remains owned. Cancelled ADD or
REMOVE leaves the corresponding in-progress phase, pending command and queue
storage retained. A failed, malformed or foreign receipt makes the owner
terminal without releasing uncertain queue/payload DMA. Unexpected outstanding
packet ownership also prevents retirement rather than being silently freed.

Fixed Rust vectors record operation/command/response fields and management TID
from the documented firmware wire contract; historical source citations remain.
Native RFH/TFH tests compose acknowledged disabled-peer ADD, actual queue
allocation and source-matched DMA fields, native API-v2 response-fenced queue REMOVE and peer
REMOVE. They also cover cancellation at both queue boundaries, malformed and
foreign receipts, wrong queue/failure/reserved response fields, station/TID/idle
rejection and authored API77 payload-version selection.
These are software ownership results. Active continuation requires the
externally qualified platform power/SAR source (§3.11) and the actual later
MLME/data/key receipts (§3.12–3.16). Native Gen2 PCI publication composes those
owners in §3.17; BA is §3.19 and recovery §3.29.

### 3.10 Host NO_IR policy

Intel host transmit/association power admission rejects any intersecting NO_IR
rule, including a narrower restrictive rule overlapped by a permissive covering
rule. Active probes additionally reject intersecting DFS rules. Every occupied
20 MHz subchannel and the full HT/VHT span apply these restrictions and the
lowest intersecting power/bandwidth ceilings. The receive-only Gen2 scan/PHY/
disabled-peer prerequisites continue to admit NO_IR while preserving their
existing NVM/MCC and complete receive-bandwidth requirements. No beacon-derived
NO_IR relaxation or automatic active Gen2 station admission is implied.

Physical carrier/peer publication does not change operator `IFF_UP` and never
invokes administrative open/stop hooks while retained driver state is locked.
Explicit registration, operator up/down and autoconnect remain administrative
events. Disconnect/failure clears carrier and peer identity while preserving an
operator-UP interface; a later physical carrier sample cannot undo operator DOWN.

### 3.11 Retained API77 platform and host power preparation

**Default (Linux mvm).** Gen2 transmit power follows Linux: the firmware/NVM
calibration and the BIOS SAR/geo/PPAG/SGOM/TAS tables published at boot
(§3.101) bound the radio, and each role's link power is SET_LINK with the host
regulatory limit capped at the NVM default (`IWL_DEFAULT_MAX_TX_POWER`, 22
dBm; `IWL_DEV_MAX_TX_POWER` at that cap), as `iwl_mvm_set_tx_power` sends it.
No per-role or per-scan SET_CHAINS/SET_DEVICE is sent, so the BIOS SAR stays in
force; P2P DEVICE sends no REDUCE_TX_POWER. A station takes the widest feature
set both sides offer (HT/VHT/HE widths, BA, per-TID QoS), else the nested-BA
profile (`Owner::select_linux_features`). The NVM/MCC/host channel admission,
NO_IR/NO_P2P and stop checks below still apply to every publication
(`mvm_power.rs` `TxPowerSource::Linux`; the fences run them without a signed
capability).

**Optional signed qualification.** The rest of this section, and every later
Gen2 section that names a signed emission program ("tag1"–"tag10",
"qualified", "signed source"), describes NARF's exact-platform NIPW
qualification. With the `signed-tx-qualification` crate feature the production
loaders require it for every Gen2 emission program, and its SAR replaces the
BIOS table for the role (`TxPowerSource::Signed`). Without the feature they
never read it. The signed paths stay compiled and fixture-tested either way.

`mvm_boot::Owner::transmit_power_request(&mut self)` returns a `PowerRequest`
containing the exact asset name
`iwlwifi/mvm-api77-power-v1-<12 lowercase MAC hex digits>.bin` and a 32-byte
binding digest. It requires the initialized NVM/MAC, currently authorized PCI
identity, the unchanged supported Gen2 MAC/RF profile, and exactly one complete
SMBIOS system, baseboard and BIOS identity. Identification grants no SAR or TX
authority. The binding hashes, in order: the ASCII domain
`NARF Intel MVM API77 qualified static legacy20 power v1`; actual PCI vendor,
device, subsystem vendor and subsystem ID as LE16; actual CSR_HW_REV and RF-ID
register 0x9c as LE32; the six-byte NVM MAC; TX/RX chain masks as LE32; the
selected firmware prefix bytes; SHA-256 of the retained complete firmware
image; and the platform digest. The platform digest hashes the ASCII domain
`NARF Intel MVM platform identity v1` followed by the complete fixed-size,
zero-padded SMBIOS system manufacturer/product/version/serial arrays and UUID,
baseboard manufacturer/product/version/serial arrays, and BIOS vendor/version/
release-date arrays. Missing or ambiguous records and zero/FF UUIDs fail closed.
SMBIOS is a provisioning identity, not a measured-boot or calibration witness.

`prepare_transmit_power().await` requires the acknowledged, unused management
queue and its still-inactive PHY/TX-disabled peer. It loads the exact requested
asset through the firmware registry and requires an authenticated NRFW signer.
The signed payload is exactly 64 bytes:

| Offset | Field |
| --- | --- |
| 0 | `NIPW` magic (4 bytes) |
| 4, 6 | LE16 version 1 and length 64 |
| 8 | exact request binding (32 bytes) |
| 40 | exact NVM MAC (6 bytes) |
| 46 | flags exactly 1: externally certified static worst-case qualification |
| 47 | zero reserved byte |
| 48 | two chains × five native v5 subband SAR limits, chain-major u8 in 1/8 dBm |
| 58 | signed LE16 maximum conducted power, 1/8 dBm, range −1024…1016 |
| 60 | signed LE16 maximum aggregate radiated gain above the firmware power metric, 1/8 dB, range 0…512 |
| 62 | two zero reserved bytes |

Flag 1 requires the signer to supply actual conservative SAR and radiated-gain
limits for this exact device/platform/firmware, covering all platform postures,
antenna/array behavior and autonomous response behavior permitted by this initial
legacy 20 MHz profile. No qualification or measured board values are bundled.
Absent ACPI WRDS/EWRD/WGDS/PPAG data never implies permissive power: this path
requires an independently provisioned signed static worst-case qualification.
Parsing a structurally valid record does not establish that its physical
measurements are correct; deployment must supply that evidence and trusted key.

The owner requires REDUCE_TX_POWER command5/response0 and firmware API change45,
retains the qualification's actual source capability before awaiting anything,
and refreshes firmware MCC once for this attempt when NVM/firmware LAR is active.
The retained NVM must include the channel. The current firmware permission then
requires VALID, ACTIVE and 20MHz; non-LAR NVM additionally requires IBSS because
Linux maps its absence to NO_IR. Radar channels are excluded from this initial
power stage. Current host policy must cover the complete 20 MHz span and obey
all intersecting ceilings, including restrictive partial overlaps, DFS and NO_IR.

It sends the genuine 44-byte pre-v9 v5 SET_CHAINS command with the signed SAR
table, then a distinct SET_LINK command for MAC0 with the minimum of signed
maximum conducted power and `(host dBm × 8 − certified aggregate gain)`.
The source capability and current host policy are checked before each power
publication and after the final receipt. A tighter final policy fails without
publishing completed preparation. Each command requires its correlated native
empty ACK; unexpected payloads, foreign receipts, lost authority or transport
errors close the owner. Dropping the future retains the in-progress phase,
qualification, pending command and queue DMA; a late receipt cannot reopen it.

`prepared_transmit_power()` returns `PowerStatus { channel,
conducted_eighth_dbm, qualification_digest }` after both receipts (including
while the later link is active) while
the qualification capability remains current. This is receipt metadata, not
ongoing transmit admission: MCC is a query snapshot and later host/firmware
policy changes require fresh admission before any future active operation.
`release_transmit_power()` forgets only a completed inactive preparation,
requires the later active-link owner to have completed deactivation, and
returns to the management-queue stage. It sends no permissive reset and leaves
firmware power restrictions intact; queue retirement remains fenced until this
step. Registry name replacement alone does not revoke an already retained blob.

Native Rust RFH/TFH regressions check the 44-byte packed power wire contract and
exercise signed registry inputs, CC77 negotiation,
SAR/link DMA bytes, fresh MCC, NVM/LAR flag differences, restrictive host overlap,
policy tightening, source-capability revocation, receipt correlation, cancellation
at each native wait and power-before-queue ordered retirement. Power preparation
alone does not authorize station TX. The retained active-link transition is §3.12
and the exclusive authentication TX window is §3.13. Association, rates/keys/security
and native publication are §§3.14–3.17; BA is §3.19 and recovery/PM §3.29.
No physical SAR, RF compliance or hardware readiness
claim follows from these software checks.

### 3.12 Retained API77 active link and receipt-fenced deactivation

`mvm_boot::Owner::activate_link().await` continues the same acknowledged,
inactive PHY0/link0, TX-disabled station0, unused station0/TID15 management
queue and signed v5 power owner. It requires `TransmitPowerPrepared`, the exact
retained peer/channel/power binding and a still-idle native queue. It does not
create another PHY, peer or packet queue. MAC_POWER_TABLE command1/response0 is
the existing awake API77 profile; other profiles fail before publication.

LINK_CONFIG uses the pre-v2 v1 208-byte payload. The firmware table may omit the
command or report UNKNOWN; Linux `fw/img.c` then defaults its payload-layout
lookup to1. Explicit layout0/1 and UNKNOWN use the same retained prefix;
other layouts or known nonzero response layouts fail before mutation. The wire
header version is independently0, from Linux `mvm/link.c`'s `WIDE_ID(3,9)` and
`fw/api/cmdhdr.h`'s command-ID version bits. Negotiated payload versions are not
copied into that header. The internal `Hardware::command_with_header_version`
expresses truly versioned command IDs. The retained Qu transport's ordinary
`Hardware::command` uses header0 throughout the reached boot/NVM/default,
scan/MCC/MAC/PHY, disabled-peer, queue and v5 power prerequisites as well. Their
payload versions and capability gates remain unchanged. §3.21 separately
records the reached Gen3 header audit and the source-defined RLC2 exception.
Literal native header tests cover every reached Gen2 command category and
the independently selected payload layouts on all three transport formats.

Activation derives its legacy basic rates from the original retained AP IEs.
Supported Rates is required and bounded to1…8 entries; Extended Supported Rates
is optional. Duplicate/empty rate elements, truncated IEs, missing actual basic
bits, unsupported mandatory rates, HT/VHT membership selectors and CCK-only basic
sets on5GHz fail. Basic bits are first intersected with the local/channel
supported set through the existing strict legacy rate parser. Linux
`mvm/mac-ctxt.c::iwl_mvm_ack_rates` then adds local mandatory response rates below
the lowest basic rate in each modulation class: lower CCK rates and OFDM
6/12/24Mbps. These are firmware control-response masks; they do not invent AP
advertisements or grant ordinary packet-rate adaptation. The signed NIPW
qualification must cover the complete resulting autonomous-response envelope;
a1Mbps AP basic rate cannot narrow that qualification to1Mbps hardware behavior.

Before any native wait, the owner reserves the exact link identity/rates and
enters `ActivatingLink`. It requeries current firmware MCC when LAR applies,
checks current NVM/MCC VALID/ACTIVE/20MHz and no-radar permission, and checks the
retained source capability and current host NO_IR/DFS/overlap/power policy.
The host ceiling must still cover the already acknowledged conducted power;
this operation never raises power or silently treats a lower ceiling as applied.
The actual source capability and host ceiling are checked before every poll of
each native command future, including when no firmware receipt has arrived.
Authority loss ends the waiter and retains its uncertain command and queue DMA.
MCC remains a query snapshot; no live firmware-regulatory notification contract
is claimed by this stage.

The native sequence is LINK_CONFIG MODIFY with exactly MODIFY_ACTIVE |
MODIFY_RATES_INFO, `active=1`, then the ordinary awake40-byte MAC-power update
with25-second keep-alive, matching Linux's channel-context assignment order.
It changes no QoS, HE/EHT, beacon timing, association, class/auth, key, BA or
station TX-disable state. Both commands require exact correlated empty ACKs,
followed by a final current qualification/host/firmware-permission check before
`LinkActive` is published. Malformed or foreign receipts and authority/transport
failures make the owner terminal without releasing uncertain resources.

`prepared_active_link()` returns `ActiveLinkStatus { bssid, channel,
cck_response_rates, ofdm_response_rates }` only after those receipts while the
source capability remains current. This is firmware-receipt metadata, not
carrier, association, a controlled port or continuing TX authority. There is no
general management/data submission surface and the peer remains TX-disabled
except during the explicitly retained authentication operation in §3.13. Host
policy changes after publication require fresh admission before a future active
operation; neither a cached status nor BSS entry can supply that authority.

`deactivate_link().await` reserves `DeactivatingLink` and sends the same legacy
LINK_CONFIG with only MODIFY_ACTIVE and `active=0`. It requires the exact empty
native ACK before clearing the retained active binding and returning to
`TransmitPowerPrepared`. This closing command remains available after the
qualification capability is revoked; continuing TX policy is unnecessary to
stop a completed link. Power, queue, peer and PHY retirement remain fenced until
that receipt. Dropping either activation or deactivation leaves its in-progress
phase, exact identity, qualification, queue and command DMA retained; a late ACK
cannot permit replay or reinterpret the link as inactive. A completed close may
be followed by a fresh qualified activation, which requeries MCC again.

Native Rust TFH/RFH smokes compose the real disabled-peer/queue and signed-power
commands through activation, MAC power, deactivation and ordered power/queue/
peer/PHY retirement. They check fixed wire bytes/header versions, observed
basic/mandatory rate masks, absent/UNKNOWN layout fallback, restrictive host and
fresh firmware permissions, source revocation, each cancelled native wait,
malformed/foreign receipts, final-publication tightening and closing after
revocation. These tests use explicit isolated policy/qualification fixtures;
they cannot authorize real hardware. No reset, DMA reclamation or autonomous RF
quiescence follows from host failure. The subsequent station/key/netdev
continuations are §3.13–3.17; BA is §3.19 and recovery/PM §3.29.

### 3.13 Retained API77 open-system authentication exchange

`Owner::authenticate_open().await -> Result<AuthenticationStatus, _>` requires
the acknowledged `LinkActive` owner, current signed NIPW power qualification,
the exact idle station0/TID15 native queue and the original observed AP/rates.
It returns `AuthenticationStatus { bssid, channel, status }`, preserving the
AP's real status code (including rejection). This is protocol metadata: it
does not publish association, carrier, a security state or a packet capability.

The implemented firmware profile is explicit: TX command9, long-group TX
notification6–8, RX-MPDU notification4 and TLC-update notification3. These are
Linux `mvm/ops.c`'s mutually consistent rates-v2 indicators, with pre-AX210
`iwl_tx_cmd_v9`'s20-byte parameters and48-byte single-frame TX response. Missing,
inconsistent or newer unsupported layouts fail before any peer mutation. The
rate comes from the lowest observed AP basic bitrate and one actual NVM TX
antenna; legacy rates-v2 and v3 share these modulation/index/antenna bits. No
PLCP/rates-v1 assumption or inferred adaptive-rate configuration is used.

Before its first wait, the owner reserves `Authenticating`. It requeries MCC
when applicable, rechecks current host NO_IR/DFS/overlap/power and firmware
VALID/ACTIVE/20MHz/no-radar permission, and discards pre-attempt RX. It then
sends ADD_STA v12 MODIFY with only `STA_FLG_DISABLE_TX` masked and cleared,
requiring the native four-byte ADD_STA-success receipt. All association,
class/auth, aggregation, key and other station flags remain unchanged.

Only this private producer can use the resulting TX window. It posts one
30-byte unprotected Authentication Request (open-system algorithm0,
transaction1) through the retained TFH queue, using explicit firmware command
rate and encryption-disable flags. It waits for an actual valid single-frame
TX receipt and then for a CRC/overrun-checked RX48 Authentication Response with
matching channel, local RA, AP TA/BSSID, algorithm0 and transaction2. Foreign,
fragmented, protected, unsupported +HTC/Order, A-MSDU and structurally invalid responses cannot complete
the exchange. The TX and AP-response waits are each bounded at two seconds.
Source capability and host power authority are sampled before each native
enable/TX/receive poll, and complete firmware/host predicates at each stage.

Before returning either AP success or rejection, the owner sends ADD_STA MODIFY
with TX-disable set again, requires its exact success receipt and the same idle
queue, and rechecks current authority before restoring `LinkActive`. Closing
does not require continuing TX permission; revoked authority still prevents
publication after its receipt. `deactivate_link` and all resource retirement
remain unavailable throughout the exchange.

Cancellation retains `Authenticating`, the exact peer/link/power/queue and any
pending command or packet DMA. Late receipts cannot replay, reopen, deactivate
or release that owner. A malformed receipt, failed TX, response timeout or
authority loss makes the owner terminal; this does not prove RF quiescence.
Six native Rust smokes compose the acknowledged power/link prerequisites with
real peer enable, packet DMA, native TX receipt, AP RX and re-disable. They cover
AP rejection, independent literal wire/rate expectations, each cancellation and
authority boundary, failed receipts, profile rejection and malformed/foreign
RX. The actual checked response, with firmware padding/trailer removed, remains
with the same power/link owner for §3.14; no synthetic authentication receipt
can seed an association plan. Native station composition is specified in §3.17.

### 3.14 Retained Gen2 legacy association and local close

`Owner::associate_legacy(ssid, AssociationSecurity::{Open,Wpa2Psk}).await`
requires the same current qualified `LinkActive` context, exact idle
station0/TID15 queue, original BSS and a successful retained authentication
response. The shared native `association::JoinPlan` validates the observed
SSID, offered legacy rates and Open or PSK/CCMP policy; it consumes the actual
completed authentication response before building an Association Request.
Required PMF/SAE, HT/VHT/WMM and unsupported required rate profiles cannot enter
this legacy path. No PMK, temporal key or controlled-port state is stored here.

Before the first native wait the owner consumes the prior authentication and
retains the plan in `Associating`. It refreshes MCC when applicable, rechecks
the current signed qualification/host ceiling/firmware channel permission and
discards old RX. A receipt-confirmed peer-enable permits only the private
Association Request producer. The actual TX must complete before a checked
RX48 Association Response from the same AP/local RA/channel can be accepted.
The complete response IE set, status, ESS/privacy capabilities and AID1…2007
with both high AID bits must validate. Supported rates are intersected with the
actual offer; every original/new basic rate must remain in that intersection.
The plan retains the response-bound AID/rates before further firmware waits.

The producer is first disabled again using its real four-byte ADD_STA-success
receipt. A separately qualified ADD_STA v12 MODIFY then applies the AP's AID
with TX-disable preserved. Linux's legacy MVM command does not synthesize
CLASS_AUTH/CLASS_ASSOC flags. LINK_CONFIG updates only response rates,
short-preamble/slot, ERP protection and beacon timing for the existing active
PHY, using original beacon interval/DTIM and the response-bound capabilities.
Mandatory control-response completion follows the same source rules as §3.12.
MAC_CONFIG v1/52 then sets its associated client bit/AID and group filter,
without enabling HE/EHT or a data producer. Command-ID headers remain0;
ADD_STA requires its native status and LINK/MAC require exact empty correlated
receipts. Source capability/host policy are checked at every qualified poll,
firmware/host predicates between stages and before final publication.

`AssociationStatus { bssid, channel, aid, supported_rates, basic_rates,
protected, short_preamble, short_slot, erp_protection }` is receipt metadata only
in `Associated` or `DataPrepared`; `protected` records the selected RSN suite,
not installed keys.
Neither Open nor WPA2 association opens carrier or a data controlled port.
`clear_association().await` is an acknowledged local firmware close: MAC
association off, disabled peer AID reset, original active-link rates/protection
and inactive-association timing restored. It requires no continuing TX grant,
does not claim an over-air deauthentication, and returns `LinkActive` only after
all exact receipts. Then the existing deactivation/power/queue/peer/PHY close
chain applies. Association cancellation/failure retains its plan, response
metadata and uncertain native command/packet DMA; a cancelled local close
cannot reopen or bypass that chain. No timeout or host failure proves RF
quiescence.

Seven native RFH/TFH smokes compose actual auth, Open/WPA2 Association Requests,
TX responses, AP replies, peer/AID/link/MAC updates and local close. Literal
wire expectations, required preflight proof, each wait's cancellation/current
authority, bound AID/rate/status/header failures, native control failures and
closing after qualification revocation exercise the composed owner. Association
metadata alone does not admit data. Native keys/RSNA and publication are specified
in §§3.16–3.17; BA is §3.19, over-air teardown §3.25 and recovery/PM §3.29.

### 3.15 Retained Gen2 normal-data queue and controlled port

`Owner::prepare_legacy_data().await` continues an actual completed legacy
association. It requires the same idle station0/TID15 management owner, exact
ADD_STA-v12 and SCD_QUEUE_CONFIG-v3/API-v2-response contracts, original BSS,
signed platform-power qualification, current host policy and firmware channel
permission. It reserves `PreparingData` and its context before the first wait;
cancelled preparation cannot retry, clear association or release another owner.

The native continuation refreshes MCC when LAR requires it, then programs
LINK208 `MODIFY_QOS_PARAMS` and firmware TLC. This station has not negotiated
WMM: DCF uses CWmin31 for an11b BSS, otherwise15, CWmax1023, AIFS2 and TXOP0.
Firmware AC order is BK/BE/VI/VO with Gen2 EDCA FIFO masks2/4/8/16. The fifth
AC, HT/TGN and WMM flags stay zero. TLC payload versions2,3,4 are selected
explicitly from the command table:24 bytes belowv3 and28 bytes forv3/v4, mode
non-HT, one valid NVM antenna, no SGI/HT/A-MSDU, and only the actual association
response's common supported-rate bitmap. Unknown/missing TLC versions fail
before publication. Payload version is separate from the native command-ID
header: LINK, TLC, ADD_STA and queue commands use header0. LINK/TLC require
correlated exact empty receipts; these strict receipt profiles still require
physical firmware acceptance, not inference from the Linux asynchronous caller.

A separate station0/TID0 queue is allocated through the real retained TFH/RFH
transport. TID0 is Linux's non-QoS data TID, distinct from management TID15.
Queue ADD requires its exact eight-byte identity/status/pointer/reserved
receipt; malformed or duplicate queue IDs retain all published allocations.
Only an Open association then clears peer TX-disable with its actual four-byte
ADD_STA-success receipt. Final source/host/firmware checks and an exact idle
queue binding precede `DataPrepared`. A WPA2 association leaves peer TX disabled
and its controlled port closed. This stage accepts no PMK, authorization flag,
temporal key or synthetic key/handshake receipt.

`prepared_legacy_data()` exposes historical
`LegacyDataStatus { bssid, channel, queue, supported_rates, protected }` only
for the terminal prepared owner and a still-current qualification.
`legacy_data_port_open(&mut self)` additionally resamples the current policy
and firmware channel predicate. Observed source/policy loss closes the owner
permanently; reinstalling policy cannot reopen it. Open returns true at this
stage; a protected association additionally requires the native §3.16 owner.
`transmit_legacy_ethernet().await` binds the original local source/BSSID,
complete Ethernet-II shape and retained sequence, excludes ordinary-caller
EAPOL, refreshes MCC when required, and submits native TX-v9 with firmware TLC
rate selection. Success requires the exact queue/SSN/native TX completion and
current final power predicates. Caller shape errors are pre-I/O/retryable;
native failure, lost authority or ambiguous completion is terminal. The
`TransmittingData` phase survives future cancellation and keeps the packet,
queue and other DMA owners until real completion/transport teardown permits
reclamation. A timeout never proves device quiescence.

`poll_legacy_receive()` performs one bounded native poll/drain and returns
`Option<LegacyReceive::{Ethernet,Eapol}>`. It admits only current-channel,
AP-bound FromDS non-QoS frames with valid CRC/overrun status, supported legacy
rates-v2 modulation/rate and20MHz width. It rejects fragments, unsupported
crypto metadata, HT-control, A-MSDUs and firmware/retry duplicates.
The native descriptor's padding and CRC trailer are excluded from Ethernet.
The controlled port never forwards WPA2 plaintext IP; a current AP/local-RA
plaintext EAPOL frame is distinguished only after its outer802.1X version and
length bounds validate. Before RSNA starts this is observation metadata, not a
MIC check or caller-supplied key authority. Once the native RSNA owner starts,
EAPOL is captured privately for §3.16. Open does not forward EAPOL to IP. A
bound AP deauthentication/disassociation closes host
admission and retains native resources without claiming an over-air response.
Current policy/source checks precede receive work and every packet publication.

`release_legacy_data().await` closes host admission before its first wait,
acknowledges peer TX-disable, retires every installed native key and its RX
epoch when RSNA is present, discards transition RX and validates idle
station0/TID0 ownership before native queue REMOVE. Only its exact eight-byte
matching receipt releases that queue and returns `Associated`. It preserves
the management queue, AP, PHY, association and signed power owner. This closing
chain remains allowed after qualification/policy loss; cancellation or malformed
receipts retain the closing/failed phase and DMA. Association, PHY, power or
management retirement cannot bypass it. Existing local association close and
link/power/management/peer/PHY teardown follow afterward.

Thirteen native smokes compose actual authentication/association, EDCA/TLC,
queue ADD, Open packet TX/RX/completion and queue retirement. Literal wire
cases cover response-narrowed rates, both contention defaults and TLC2/3/4;
other cases cover each wait's cancellation/current policy/source, fresh MCC,
malformed/foreign command/packet/close receipts, DMA retention, WPA2/EAPOL port
isolation, receive geometry/padding/retry/AP-close, rejected caller packets and
terminal policy reinstallation. These software tests do not publish a Gen2
netdev or establish RF/firmware acceptance. Native PMF is §3.33, over-air
teardown §3.25 and recovery/system PM §3.29. Native PCI/netdev and
beacon-loss integration is specified in §3.17; the separately qualified
BA/reorder continuation is §3.19.

### 3.16 Retained Gen2 WPA2-PSK/CCMP native key and RX epoch owner

`Owner::secure_legacy_wpa2(pmk).await` continues a protected `DataPrepared`
legacy association with an idle normal-data binding and the original observed
PSK/CCMP RSN offer. It requires API change29 (`TKIP_MIC_KEYS`), exact
ADD_STA_KEY payloadv2/v3, RX-queue-sync commandv1 and notificationv1. Linux
`iwl_mvm_send_sta_key` defaults missing/UNKNOWN key-table entries to v2 when
API29 is present; fixed sync-v1 IDs need not be enumerated in that table.
Explicit incompatible layouts and unavailable nonce entropy fail before native publication. An
observed source/host-policy loss is terminal. There is no caller completion,
crypto-status or authorization boolean. The guarded entropy source supplies a
fresh SNonce; shared Rust `security::Session` authenticates the original EAPOL
PDU, replay, MIC, wrapped GTK KDE and original AP RSN. This path remains
legacy20, non-QoS, single station and WPA2-Personal without PMF.

The owner reserves `SecuringData` and its zeroizing PMK/session/key state before
the first native wait. It enables the peer only for its private EAPOL producer,
using the retained station0/TID15 queue, response-bound basic rate and native
TX-v9. Ordinary callers still cannot transmit EAPOL or use the closed data
port. M2 and M4 require actual positive queue/SSN TX receipts. The exact
retained authenticated reply is bound to the native frame before submission;
no key installation or port commit precedes the terminal M4 receipt. Rekey
replies are hardware-encrypted with the old installed PTK until that receipt.

Key changes acknowledge peer TX-disable, remove an occupied slot with its
native receipt, then add authenticated new material. `ADD_STA_KEY` uses bare
ID0x17/header0 and the76-byte v2/v3 structure from Linux `fw/api/sta.h` and
`mvm/sta.c::{iwl_mvm_send_sta_key,__iwl_mvm_remove_sta_key}`. Station0 owns
PTK slot0 and GTK slots1..4 (key IDs0..3). Flags retain WEP-key-map plus CCM,
key ID and multicast; REMOVE uses NOT_VALID/NO_ENC with all key/sequence
fields zero. Each receipt must be exactly four bytes with full status1.
The authenticated GTK RSC is48-bit; Linux's six most-significant-first
`ieee80211_key_seq.ccmp.pn` bytes use the v2 hole at2/3 or v3 contiguous
layout. Fresh key material starts firmware TX PN0; firmware owns IV/MIC
insertion and increments. This never resets an existing key's PN.

After key receipts, the real single RX0 queue is synchronized with
`TRIGGER_RX_QUEUES_NOTIF_CMD` group5/ID2/header0:20 bytes, flags0, mask1,
count8 and internal type0/sync1/monotonic cookie. An exact empty command
receipt and the matching12-byte group5/ID0xff notification are both required.
Malformed markers fail; foreign cookies cannot commit an epoch. Pre-marker
data is discarded before replay reset, while a bound AP disconnect remains
terminal. Only this actual RX ordering marker permits the new PTK replay
epoch or new GTK floor to commit. A final native peer-enable receipt and
current signed platform source, host policy and firmware channel checks
precede the protected data port. Linux primary references are
`mvm/mac80211.c::iwl_mvm_sync_rx_queues_internal`,
`mvm/rxmq.c::iwl_mvm_rx_queue_notif`, `mvm/sta.h` and `fw/api/rx.h`.
The exact empty command-ACK profile still needs physical API77 acceptance.

`poll_legacy_receive()` captures bounded native EAPOL privately once RSNA
starts; `service_legacy_wpa2().await` drives captured retransmissions/rekeys
with the same owner and credential. Its input is actual native receive,
not caller-provided EAPOL. Duplicate authenticated M3 replies reuse the exact
cached M4 and never re-add keys or reset replay. Pairwise rekey uses a fresh
SNonce and keeps the old native PTK until the new M4 receipt. Unchanged GTKs
retain their PN and take the maximum authenticated RSC. Old key IDs remain
owned until replacement or close. Retired-material fingerprints survive data
and association recreation. Active-exchange GTK rollback fails closed;
§3.20 adds receipt-fenced RX-only GTK restoration at the maximum saved replay
floor and §3.30 extends it to cross-peer/index GTKs and floor-safe PTK reuse. Exhausting32 retained fingerprints fails closed.

`legacy_data_port_open()` also admits a terminal protected RSNA owner.
`transmit_legacy_ethernet()` submits protected native plaintext DMA for
firmware CCMP under the installed PTK, still requiring exact native TX
completion and current qualification. Receive requires real API4 CRC/overrun,
station0 source-found/key-valid, CCM/MIC-OK/decrypted status, original AP and
channel, the retained CCMP IV, and monotonic per-key non-QoS PN. Native
descriptor padding/trailers are excluded. Invalid metadata never advances PN;
plaintext IP, unknown group keys and replay remain denied. Ethernet is
published only after the port's final commit. Firmware crypto metadata grants
no authority without the retained native key receipts and current source.

Cancellation retains the exact phase, EAPOL reply, pending/new/old keys,
cookie, commands and queue/packet DMA; late receipts cannot reopen it. Failed
or ambiguous transactions require transport retirement/reset, not a retry.
`release_legacy_data()` closes admission before its first wait and executes
peer-disable → each installed native key REMOVE → actual RX epoch marker →
idle data-queue REMOVE. Closing is permitted after source/policy revocation;
only exact receipts retire resources. No timeout proves RF quiescence.

Fifteen native smokes use the actual TFH/RFH publication path, an
independent authenticator with real MIC/AES key-wrap and device-key CCM
encryption/decryption. They cover both key layouts; M4/key/fence/port ordering;
encrypted bidirectional Ethernet; duplicate, group and pairwise rekeys;
nonzero RSC; every native wait's cancellation/current authority/failure;
malformed and foreign markers; RX-prefix retirement; exact full status;
native crypto/PN/group-floor denial; source-defined omitted/UNKNOWN version
fallbacks; old-material rejection; AP close during
the epoch; and key/queue closing ownership. These are software conversation
tests, not hardware acceptance. Native interface publication is §3.17.
PMF/WPA3 is §§3.33/3.45, wider channels and VHT/HE §§3.36–3.39/3.44,
over-air teardown §3.25 and recovery/system PM §3.29.
The separately qualified BA/key-epoch continuation is §3.19.

### 3.17 Native Gen2 provisioning, interface and retained worker

The common deferred PCI startup retains Gen2 bindings as well as Gen3.
With BME verified off it maps BAR0 once and reads actual `CSR_HW_REV` and
`CSR_HW_RF_ID` under the current PCI capability. `gen2_profile::select`
chooses CC for discrete2723 or the exact Qu/QuZ MAC stepping and JF/HR RF
pairing for02f0/43f0/a0f0. It resolves one canonical
`iwlwifi/<discovered-prefix>-77.ucode`; the old static API100 diagnostic
ladder, another RF image and a PNVM sibling cannot satisfy that input.
Missing/invalid inputs preserve the same Parked binding/mapping. Discovery is
rechecked before the one-shot Starting transition. Native context-v1 boot,
ALIVE6/unified init, NVM and runtime configuration use the retained owner.
Failure/cancellation after this transition remains terminal and retains the
transport's stop/fence/quarantine policy; no second firmware owner is created.

API selection follows Linux `iwl-drv.c` and `fw/file.h`: API_NEW_VERSION bit20
selects the full header word; otherwise API is header bits8..15. The
FW_VERSION triple is display major/minor/local-component metadata and never
substitutes for this API. All three Gen2 startup gates require the resulting
API77. Gen3 command-ID/header behavior is specified separately in §3.21.

The same initialized `Arc<mvm_device::Device>` is retained before registration.
One-shot publication stages private IPC channels, validates current executable
firmware/PCI authority and the actual network Grant capability, then registers
the netdev, wireless interface and worker. Failed registration cannot publish
replacement endpoints. Carrier and controlled port start down. The public
`gen2_transmit_power_request().await -> Gen2TransmitPowerRequest` returns the
configured owner's exact MAC/PCI/MAC-RF/firmware/SMBIOS binding and expected
signed-input filename. It supplies metadata for external measurement, never
board limits or transmit permission. Missing SMBIOS facts fail closed.

The default published station profile is non-QoS legacy20 on NVM
2.4/5-GHz channels. §3.18 adds a separately qualified WMM/HT20/SISO profile;
SAE/PMF (§§3.33, 3.45), HT40/NSS2/VHT (§§3.36–3.39) and HE (§3.44) are
further qualified profiles, P2P roles are §§3.73–3.79, and EHT does not
apply to this hardware.
WPA2 handshake offload is advertised only for the actual key-v2/v3 and
RX-sync-v1 contract, including its source-defined defaults. Passive scans
accept exact canonical frequencies/legacy selectors, reject contradictory
selectors and unsupported active/random/dwell/probe-IE requests, and filter
returned SSIDs. Current receive policy, including restrictive overlaps, is
resampled at native waits and result publication. NO_IR still permits passive
receive. Association conservatively bounds every original observation by the
scan's start time, no older than10 seconds, and requires exact
BSSID/SSID/channel/frequency. Completion never refreshes an early beacon's age;
a scan longer than10 seconds requires a fresh scan before association.
Owned SME elements are validated and
appended by the shared legacy plan; unsupported PHY/WMM/security promises are
rejected before native PHY/queue publication.

Association loads and decodes the exact signed static-power input before its
first PHY/queue operation. Missing/malformed input remains a retryable
Configured owner. It then composes actual inactive PHY, disabled AP peer,
management queue, v5 power/SAR, active link, authentication, response-bound
association, DCF/TLC/data queue, and Open or native WPA2 controlled-port
receipts. An input credential becomes zeroizing retained work; no caller
boolean or EAPOL bytes can open the port. Ordinary frames still cannot inject
EAPOL or request unsupported descriptor/offload shapes.

One driver-owned Work slot retains the complete control, EAPOL/rekey or data
future and its async-safe state guard. Both the executor worker and synchronous
network drain poll that same slot. Dropping an external waiter retains the
native transaction, result and DMA; a current firmware/PCI invocation surrounds
each native future poll. The operation's current channel policy and, for an
active station, actual signed-power source are checked as well. Packet waits
remain native receipt/deadline driven and do not depend on a second task.
One normal data packet is retained through exact native TX completion; native
RX and captured EAPOL/rekey work precede further ordinary TX. Wakeable
completion records return control results without handing ownership back to a
cancelled waiter.

Carrier, TX/RX IPC and the final stack callback are enclosed in current
executable-firmware, PCI and signed-power invocations with fresh host policy.
PCI publication additionally verifies MEM/BME/INTx-disable readback. Power
tokens come only from the completed native power owner. A monotonic station
generation rejects a cached token after close/rejoin or a later key-port
commit, even when the same source remains valid. Old packets are discarded
without closing a successor; RX IPC is drained on local close or rekey admission
closure. Ordinary TX does not change this generation. Stack callbacks run after
owner/ring/admission locks drop so
ARP/ND can reenter enqueue. Authority loss latches terminal closure;
reinstalling policy cannot revive it. Native/model constructors remain
distinct; only the private RAM fixture skips physical PCI reads.

Disconnect closes host admission and records cleanup intent before awaiting
the work/state locks. Existing published TX may consume its terminal native
receipt, while the transport rejects a new packet publication after that
intent. A late association result cannot reopen carrier. The worker retains
cleanup even if the disconnect waiter is dropped. Exact retirement is data
peer-disable → native keys/RX epoch/data queue → MAC/BSS state → link/MAC power
→ power-admission release → management queue → AP peer → PHY unbind/remove.
Only terminal receipts return Configured and permit another passive scan.
Uncertain/failed native phases stay quarantined instead. This is local
retirement; it sends no over-air deauthentication and claims no RF quiescence.

Native receive tracks valid bound AP beacons/data/EAPOL and closes admission
after10 seconds without such evidence. A bound native AP disconnect is also
terminal. A failed station is restarted by §3.29 recovery before the next
scan; system suspend/resume is also §3.29. There is no roam or in-place
retry of a failed/ambiguous transaction. Existing retired-key fingerprint
and32-entry-history restrictions remain. §3.20 adds the narrowly bound GTK
reconnect path without resetting its PN (§3.30 adds cross-peer/index GTK and
floor-safe PTK reuse); cross-role reuse and an ambiguous retirement are never
authorized by a cached fingerprint.

Fourteen registered native smokes cover twelve interface conversations
and two discovered-profile/identity cases. The interface fixture begins after
ALIVE/unified init, then uses actual NVM/default commands, scan, MLME, signed
power and RFH/TFH queues; separate native boot tests cover boot ownership.
Open and WPA2 cases run the real kernel DHCP client through DORA and exact
bidirectional Ethernet/IP with the independent AP and actual installed-key CCM.
Other cases exercise held M4 waiter cancellation/sync progress, rekeys, source/
policy loss, pending cleanup, beacon loss/AP close, pre-I/O/busy/measurement
denial, actual publication Grant revocation, and retired publication generations.
An independently advanced fixture observation clock checks a15-second native
scan, exact10-second admission and one-cycle-expired denial before native PHY/queues.
The existing boot-resource test also covers literal new/legacy API selection.
These Rust tests establish software contracts, not silicon/firmware/RF
acceptance or the existence of a measured board qualification.

### 3.18 Qualified native WMM and HT20/SISO

The same retained `mvm_device` worker can select an optional BE/TID0 WMM
profile and HT20/SISO/MCS0–7 with optional SGI20. The actual native NVM4 SKU
must enable11n and usable TX/RX chains; firmware must advertise TLC_OFFLOAD43,
TLC command2/3/4, ADD_STA12/response2 and SCD_QUEUE_CONFIG3/response2, and the
same consistent TX-v9/TX-response6–8/RX4/TLC-update3 rates-v2 contract. These
facts come from the retained executable/native response. A PCI name or Gen3
encoder cannot enable this path. Missing optional PHY retains legacy admission
only when its actual rate/membership requirements permit it. HT40, NSS2,
VHT/HE and LDPC/STBC are absent from this tag2 profile (see §3.28 and
§§3.34–3.39, 3.44). Tag2 keeps TX aggregation disabled; the separately
qualified aggregation program is §3.19.

`JoinPlan::prepare_with_phy` consumes the exact original BSS and the local
`LocalHt::siso20(true,true)` implementation profile. It owns the HT capability
IE, strict directional AP offer/response intersection, mandatory HT selector,
basic MCS and primary/operation checks. Caller HT/WMM/operation IEs remain
rejected. The driver appends only its own WMM Info with no U-APSD. The actual
bound response must confirm WMM parameters and selected HT Capabilities plus
Operation; invalid/missing/broader facts never reach native peer/port commit.
AP RX support narrows native TX MCS/SGI, while native RX remains bounded by
the locally advertised SISO/MCS0–7/SGI20 facts. A WMM-only AP uses QoS at
legacy rates, without TGN/HT flags. BE ACM, malformed/duplicate ACI records
and TXOP*32 overflow are rejected before PHY/queue publication. The first
producer deliberately sends ordinary Ethernet only as BE/TID0; it does not
claim DSCP classification, other AC/TID queues or TSPEC admission.

The emitting measurement is separate from §3.11's static legacy20 profile.
`gen2_ht20_transmit_power_request().await` returns metadata for
`iwlwifi/mvm-api77-ht20-siso-wmm-power-v2-<MAC>.bin`; it grants no limits or RF
permission. Its SHA-256 binding uses domain
`NARF Intel MVM API77 qualified static HT20 SISO MCS0-7 SGI20 WMM-BE power v2`
plus the same actual PCI/MAC/RF, NVM antenna, firmware, MAC and unambiguous
SMBIOS facts. Signed NIPW retains the64-byte wire format/version1, but byte46
is emitting-program tag2 rather than legacy tag1. The external qualification
must cover the legacy management/EAPOL program and the entire additional
HT20/SISO/MCS0–7/SGI20/WMM-BE program over all supported bands, platform
postures and states, with measured SAR/gain/conducted ceilings. A legacy tag1
asset cannot satisfy tag2, even with the same MAC/binding supplied. Selection
of WMM (including WMM-only legacy QoS) requires tag2; an absent input leaves
the native owner Configured/retryable and does not silently emit the new
program using legacy measurements. No measured values are supplied by this code.

After actual Association Response, native ADD_STA48 receives the response AID,
20MHz/SISO and AP density/AMPDU-factor/SMPS flags under exact masks. U-APSD
ACs remain zero and every aggregation TID remains disabled. LINK_CONFIG208
programs QoS flags UPDATE_EDCA and, only for HT,TGN; AP CW/AIFS/checked
microsecond TXOP in BK/BE/VI/VO order with native FIFO masks2/4/8/16. ERP and
HT protection follow the source operation. Native TLC24/28 version2/3/4 sets
HT mode1, width20, one qualified chain, response-intersected NSS1 MCS and
version-specific SGI20; this tag2 profile keeps NSS2, wider rates,
LDPC/STBC and TX A-MSDU zero. Separately measured extensions are defined
in §§3.34–3.39 and §3.43.
Native peer, LINK and TLC receipts precede the data queue/controlled-port
publication. Existing command header0, qualified-power/source/current-policy
checks at each wait and cancellation/DMA retention remain required.

QoS data uses the actual station0/TID0 queue,26-byte MAC header,2-byte
transport pad and TX-v9 offload geometry. Firmware owns CCMP IV/MIC/PN and
actual TX receipts. Native RX accepts only the selected local MCS/NSS/width/GI
bound, valid normal-QoS headers/TIDs0–7, current source station/key/MIC/decrypted
metadata and unnegotiated-BA sentinel. Ordinary and EAPOL traffic retain the
same real RSNA/key-epoch owner, per-key/TID PN floors and authenticated GTK RSC.
The independent native firmware model authenticates actual26-byte CCMP AAD
and nonce priority; it cannot substitute an authorized/decrypted caller flag.

The local HT capability implies3839-byte receive A-MSDU support. The API4
receiver therefore stages firmware-deaggregated subframes, a cloned replay
state and reconstructed aggregate extent until the native last marker. It
requires initial index0, contiguous bounded indices, exact peer/TID/sequence/
key/PN identity, no HTC or negotiated BA, valid source/destination and bounded
Ethernet geometry. No packet or replay floor is published for an incomplete,
foreign, timed-out, oversized or malformed suffix. Inner EAPOL/preauth/tunnel
control and invalid EtherTypes are excluded, including through up to two VLAN
tags. Completion commits the one aggregate's replay state and then releases
the checked batch. A100ms partial deadline, key transition/RX marker, local
close and terminal failure discard private partial state. There is no claim
that arbitrary index1 suffixes can establish completeness. Native index/size/
RF acceptance remains physical testing work.

Under tag2, BA remains unnegotiated. A genuine bound ADDBA request earns a bounded actual
status37 decline on the native management queue under driver-retained Work;
late receipt/cancellation cannot open an aggregate producer. Valid Ethernet
already received behind that action is privately retained and later delivered
under fresh publication grants. Rekey flushes old private batches before the
new key epoch. A changed bound AP WMM/HT beacon profile closes admission;
there is no asynchronous EDCA/PHY reconfiguration shortcut. All final IPC/
stack publication continues to require current firmware/PCI/signed-power and
station-generation authority after owner/ring locks drop.

Seventeen native smokes cover Open/WPA2 worker DHCP/IP, literal EDCA/peer/
TLC2/3/4, distinct qualification denial, each native wait's failure,
cancellation and source/policy loss, directional rates/GI and TID replay,
real whole-aggregate CCM plus staged deaggregation/no-PN/prefix leakage,
malformed/control/oversize/timeout/close/key-epoch boundaries, mandatory HT
selector/caller rejection, response binding, WMM-only legacy fallback, bound
beacon changes and ADDBA decline preserving following native IP. These tests
exercise software contracts; they do not establish a measured board envelope,
real firmware/RF acceptance or throughput.

Primary layouts/selection follow Linux `iwl-nvm-utils.c::iwl_init_ht_hw_capab`,
`iwl-nvm-parse.c::iwl_get_nvm`, `mvm/{sta,rs-fw,mac-ctxt,link,tx,rxmq}.c` and
`fw/api/{nvm-reg,sta,rs,mac,mac-cfg,tx,rx}.h`. The Gen3 `ht_vht::apply_*`
payload encoders are deliberately not used for native MVM peer/TLC commands.

### 3.19 Qualified native Gen2 Block Ack and BE packet pipeline

This section defines a retained native aggregation program. Its twenty-one
native smokes validate the software conversations and ownership checks, not
firmware/silicon/RF acceptance or a throughput measurement.

The optional program requires §3.18's actual HT20/TLC_OFFLOAD43 contract,
compressed BA notification4/6/7, FRAME_RELEASE1 and BAR_FRAME_RELEASE1.
Recipient BAIDs use the original ADD_STA48 layout without
BAID_ML_SUPPORT63, or the source's RX_BAID_ALLOCATION_CONFIG v1/v2 layout
when that capability is present (§3.41). Unsupported optional tables retain
unaggregated tag2 operation and actual ADDBA declines. A source-supported
profile never falls back to a different BAID ABI.

`gen2_ba_transmit_power_request().await` returns metadata only, for
`iwlwifi/mvm-api77-ht20-siso-wmm-ba-power-v3-<MAC>.bin`. NIPW remains64 bytes,
wire version1, with byte46 emitting-program tag3. Its distinct binding domain is
`NARF Intel MVM API77 qualified HT20 SISO MCS0-7 SGI20 WMM-BE TID0 TX-BA pipeline8 RX-BA32 control power v3`.
The same exact hardware/NVM/firmware/SMBIOS inputs remain bound. External
measurement must cover the entire legacy/HT20/SISO/SGI20 program plus
firmware-managed BE/TID0 aggregation/retries, at most8 outstanding normal
Ethernet packets<=1514 bytes each, and recipient immediate Block Ack/control
responses. It must cover the actual firmware's aggregate/TXOP/retry program,
not a host-invented BA window or inferred board allowance. Tag1/2 cannot enable
either new producer. Missing/mismatched tag3 fails before PHY/queue publication;
no measured values are manufactured by the implementation or fixtures.

TLC43 means Linux `TX_AMPDU_SETUP_IN_HW`: the firmware manager owns TX
ADDBA/DELBA/BAR negotiation, SSNs and retries. Host code does not send a
synthetic TX ADDBA or reset sequence to0. An actual ADD_STA48 modify with
`STA_MODIFY_TID_DISABLE_TX`, bitmap0xfffe and native status-success receipt
permits only station0/TID0 aggregation. No obsolete32-bit queue mask is used.
The existing TVQM queue36-byte request/8-byte ADD/REMOVE receipts remain the
scheduler owner. The retained netdev Work copies up to8 admitted ordinary
Ethernet packets and posts8 independently retained TX-v9 DMA buffers, then
waits for their native terminal prefix. EAPOL remains exclusively with RSNA's
management queue; pending key/control/close work stops replenishment.

Qu scheduler pointers wrap at256 (`cfg/22000.c`), independently of128 host
descriptor slots and12-bit802.11 sequence numbers. Monotonic host completion
tokens are reconstructed only inside the retained outstanding interval.
Native single48-byte TX responses retire only a checked prefix; a failed
oldest retry makes the batch terminal and leaves an unacknowledged tail pinned.
C5 header32 plus bounded TFD8-byte entries is validated before any reclaim:
station0, enabled queue/TID0, known flags/reserved fields, exact bounded union
extent and first-unacked pointer inside owned descriptors. RA/TID debug data
and global `txed/done` counts cannot create descriptor credit. Zero-TFD debug
notifications retire nothing. A partial prefix cannot complete the tail.
Manager refusal can fall back to genuine native single receipts; no model or
caller flag substitutes for them. Unknown/malformed/timeout receipts close
admission and retain uncertain DMA instead of authorizing slot reuse.

Recipient sessions cover TIDs0–7, up to32 MPDUs per TID, one RFH queue. A
bound original ADDBA request supplies dialog, immediate policy, original SSN,
window and timeout; the tag3 response clamps the window to32 and clears nested
A-MSDU support. The separate tag4 continuation is defined in §3.24. The owner
reserves before native publication. ADD_STA48 uses
only ADD_BA_TID, TID@28, SSN@30 and window@44. Its exact status dword must
report success, BAID_VALID and a unique allocated BAID<32. Explicit native
BA-resource refusal earns a real negative response; malformed/uncertain
allocation quarantines the owner. The positive Action response must itself
have a terminal native management TX receipt before RX delivery activates.
An exact repeated dialog can repeat its saved positive response without
allocating again; a changed live agreement is declined. AP-originator DELBA
retires our RX agreement; AP-recipient DELBA belongs to the TX firmware manager.

Original Qu48 native MPDUs enter a bounded opaque reorder owner before host
PN/deaggregation. It is seeded by `advance(actual_addba_ssn,now)`, never by
an invented fresh0. Current BAID/TID/AP/local/channel, original sequence vs
descriptor SN, CRC/PHY/header/key/MIC metadata and OLD_SN/nested-aggregation
restrictions precede storage. Current authority and native crypto/PN admission
are checked again when packets release. Thus SN102/PN502 before101/501 does
not consume the newer PN prematurely. Per-TID windows are independent and
handle non-power-of-two sizes and4095→0. Native C3 and C2 station/TID/BAID/NSSN
receipts advance only the matching session; raw forwarded BAR is not applied
again. A valid compressed BAR without an agreement earns actual reason38
REQUIRE_SETUP DELBA. A100ms hole bound prevents indefinite buffering; negotiated
idle timeout schedules genuine native removal and reason39 DELBA. Under tag3,
nested A-MSDU-in-A-MPDU remains unnegotiated/rejected without consuming PN. Standalone
§3.18 A-MSDU keeps its separate complete-only deaggregation owner.

Original QoS Ack Policy may be normal0, or BlockAck0x60 only for the exact
active native BAID/TID agreement. EOSP and other unsupported policies remain
rejected; tag3 also rejects nested A-MSDU. The downstream crypto/data parser checks the same original
header without rewriting it; a native protected BlockAck-policy vector
checks both successful delivery and foreign/unallocated-policy PN isolation.

On key replacement/local close, the retained worker stops new packets, reaches
all native TX terminal receipts, disables the firmware TX aggregation permission,
removes each RX BAID with real ADD_STA REMOVE_BA_TID receipts, and issues
RX-sync-v1 carrying the actual internal DEL_BA type1, BAID and monotonic cookie.
Only its exact single-RFH marker permits discarding/reusing the host session
map. An ordinary command ACK is insufficient. Old raw reorder packets/private
deaggregation batches cannot cross the changed key/peer epoch. Fresh RX BA
requires a new genuine peer ADDBA. Cancellation retains the same Work/native
phase and DMA; revocation, malformed stop/marker or timeout does not reconstruct
an owner or reclaim hardware-visible storage. Current signed power, policy,
firmware/PCI and station-generation fences remain required at every enabling
wait and final ring/stack publication. Closing admission does not establish
firmware capability revocation, RF silence or a reset/DMA-reclamation proof.

The native tests cover Open/WPA2 retained kernel DHCP/IP, eight real
independent TX buffers, partial/compressed/single completion and scheduler wrap,
manager refusal, all recipient TIDs/SSNs/window wrap, genuine C2/C3/BAR/DELBA,
allocation/positive-response/removal/marker uncertainty and cancellation,
malformed native receipts, current source/power/policy loss, duplicate/dialog
binding, unallocated/foreign/old/nested RX and PN isolation, rekey and local
close. Expected wire bodies and independent authenticator CCMP/AP behavior
remain native Rust, with no external compiler/source adapter or vendor binaries.

Primary contracts: Linux `mvm/{mac80211,sta,tx,rxmq}.c`, `fw/api/{sta,tx,rx}.h`,
`fw/file.h`, `cfg/22000.c`, `pcie/gen1_2/{internal.h,tx,tx-gen2}.c` and
`net/mac80211/{agg-tx,agg-rx,rx}.c`. Firmware43 TX setup and legacy ADD_STA BAID
selection are deliberately distinct from the Gen3 aggregation helpers.

### 3.20 Native GTK replay history and reconnect

The retained Gen2 owner keeps a bounded ledger of key fingerprints, peer,
key role/index, seventeen committed RX PN floors and native retirement proof.
It retains no additional plaintext key material in that ledger. Six retained
worker reconnect smokes plus a native history-capacity smoke cover it; no
hardware or external interoperability outcome is inferred from them.

Only a new authenticated four-way exchange may restore a retired RX-only GTK
whose exact material fingerprint, AP BSSID and key index match. The previous
key REMOVE must have a successful native receipt followed by the matching
single-RFH RX epoch marker. Dropping a close/rekey waiter, a command ACK alone,
or installation metadata never marks the ledger reusable. Cross-role
material and GTK rollback during an already active exchange are never
reusable; §3.30 defines cross-peer/cross-index GTK restore and same-peer PTK
reuse. Duplicate M3 and unchanged live GTK behavior remains unchanged: no
repeated native key ADD or replay reset.

The new GTK's native RSC is `max(authenticated RSC, all retained TID floors)`.
Linux `mvm/sta.c::iwl_mvm_send_sta_key` likewise selects the maximum receive PN
across non-QoS and all QoS TIDs for the single native key-install field. This
may conservatively drop a lagging TID after reconnect; it cannot lower any
retired floor. API-v2's PN hole and v3's contiguous layout remain exact, and
host floors are restored to the same conservative bound before carrier.
The GTK remains receive-only: every normal ToDS TX uses the pairwise AP key;
no group TX counter is reset into a new multicast producer. The48-bit exhausted
GTK floor requires actual new material. Fresh PTK nonce/M4/native key/marker
receipts and current power/source/policy/PCI/generation fences still gate the
new controlled port; a cached GTK grants none of them.

Existing fingerprints are updated rather than counted twice on permitted GTK
restoration. Newly observed material consumes one of32 bounded records; records
are never evicted to make old material appear fresh. Exhaustion fails before
new key/reply I/O and retains the native owner. History is held in memory
for the current boot (§3.30 carries it across native owners of one radio),
not persistent storage across boot. There is no indefinite-history claim or
permission to reconstruct an ambiguous old native key slot.

Tests compose actual authentication/association, same retained owner, native
key removal/marker/queue/PHY close, a new AP four-way exchange, literal restored
native RSC and actual CCMP replay rejection across TIDs, DHCP, cancelled/held
M4 and retirement marker, current grant loss, repeated reconnect and exhausted
PN. A genuine30-rotation native group-rekey conversation checks the32-record
bound. Existing active-exchange old-GTK rejection remains a separate regression.

### 3.21 Native command IDs and receipt-fenced Gen3 queue retirement

The reached Gen3 control callers have been audited against local Linux
`fw/api/cmdhdr.h`, `pcie/gen1_2/tx-gen2.c`, MVM `fw/coex/power/scan/phy-ctxt/
mld-mac/link/mld-sta/time-event/rs-fw/mld-key/sta.c`, and MLD equivalents.
Bare opcodes and `WIDE_ID(group,opcode)` contain zero command-ID version bits.
Qu, AX210 and Bz transport send header0 for these callers independently
of discovered payload layout versions; those payload-version, exact device,
firmware and response extent gates remain unchanged. RLC-v2 is the source
exception: `iwl_mvm_phy_send_rlc` explicitly uses
`iwl_cmd_id(RLC_CONFIG_CMD,DATA_PATH_GROUP,2)`. Its native Gen2 PHY continuation
sends header2 via the explicit command-ID path. It is not inferred by
copying an arbitrary negotiated payload version into the header.

The native literal header regression covers29 bare/WIDE_ID identities plus
the explicit RLC ID across all three completion formats. A composed native
PHY/RLC regression checks the actual32-byte RLC program and header2 after
each preceding firmware receipt. The Sc DHCP/AP model independently validates
payload formats and header0.

Gen3's reached `remove_tx` shares the strict TVQM-v3 retirement owner with
Gen2. The caller must first reach terminal packet DMA; exact station/TID/queue
binding is checked and a Removing state is retained before the first await.
An external waiter disappearing cannot reopen that queue's packet producer,
replay REMOVE or reuse its slot. The genuine native response must be exactly8
bytes, name the retained queue and report zero status/reserved fields before
queue storage is dropped. REMOVE ignores the documented ADD-only initial write
pointer rather than resetting state from it. Malformed/foreign/failed receipts
retain queue storage. A late ACK after a raw transport waiter has disappeared
does not reconstruct a validated logical owner. The existing retained worker
keeps its future; otherwise a separately proved real stop/reset is required.

Three native transport smokes exercise exact/failure/foreign receipts,
post-publication cancellation, late receipts, pending packet DMA, station/TID
identity and queue IDs>255 across Qu/AX210/Bz. The full Sc Open/WPA2 DHCP/IP
fixture supplies the genuine8-byte native REMOVE receipt. No matched
PCI/API profile is admitted by a header correction or by these fixture vectors.

The reached MLD recipient BA path also reserves its positive response and
retirement states. A BAID returned by allocation cannot admit reordered data
until the actual positive management packet has a successful native terminal
TX receipt. Cancellation leaves that window inactive; late packet receipts or
duplicate peer dialogs cannot reconstruct the missing logical owner. The
existing standalone Window constructor remains a sequence primitive; only the
composed station lifecycle controls these native receipt transitions.

Before host BAID/window reuse, native REMOVE must return its source-defined
four-byte response (its ADD-only BAID value is ignored), then
TRIGGER_RX_QUEUES_NOTIF carries the single-queue MLD DEL_BA payload: type1,
three reserved zero bytes, monotonic cookie and exact retired BAID. This differs
from MVM's type16/sync16 prefix. The genuine echoed RX marker, not command ACK
or an idle notification drain, orders the retired packet prefix. Timeout,
malformed identity, dropped owner or failed native command leaves the window
quarantined. A real DMA-stop/BME-clear restart is the only path that clears a
lost native epoch reservation; cookies do not silently restart at0.

Old data/reorder-release prefix packets are discarded without PN commit.
Up to32 original native management packets are retained for the Connection's
existing AP/PHY/PMF control checks after the marker, so retirement does not
swallow an actual AP disconnect or changed PHY beacon. Native packets also
must name the retained operating channel before altering the connection.
This helper does not publish Ethernet or acquire new radio authority.
Three native epoch smokes cover exact/stale/foreign/malformed markers and
ACKs, prefix handling and cancellation across AX210/Bz. Three composed native
post-association Connection smokes exercise positive-response activation,
late receipts/duplicate dialogs, real BAID remove/marker ordering, reordered
PN discard and bound/foreign-channel peer loss. The post-association models
do not establish a new physical profile.
Primary layouts are Linux `mld/{agg,rx}.c`, `mld/{agg,rx}.h` and `fw/api/rx.h`.

### 3.22 Retained executable/PNVM authority and MLD receive publication epochs

The common native startup binds the actual selected executable and any
external PNVM `Asset` before starting firmware. Binding invokes each original
registry capability and compares its bytes, SHA-256 and signer with the retained
immutable copy. It cannot silently rebind the same Hardware owner. A cloned
capability owner survives the bootstrap caller, instead of retaining only bytes
or treating possession of a prior grant as current validity.

Each boot-future poll runs inside those actual executable/PNVM and PCI
invocations. Native command/TX descriptor publication, RFH copy/completion and
the receive-port commit use the retained current source fence. After native
startup the PCI fence also checks MEM_SPACE, INTX_DISABLE and BUS_MASTER in
the actual function's command register. Source revocation or lost native
authority fails admission while uncertain DMA stays pinned; installing another
blob under the same registry name cannot revive an old capability owner. The
cfg-only private RAM model never supplies physical PCI or firmware acceptance.

The MLD Device encloses registration, carrier/BSSID, TX IPC allocation/enqueue,
RX IPC publication and the actual stack callback with its retained source fence.
A monotonic association publication generation invalidates old outputs at close
intent before an asynchronous mutex can be acquired. The literal-name ACTIVE
identity is checked too, so an old Arc or late output cannot down or publish
through a successor interface. Source denial is terminal; an inner ring-full
result remains retryable. Callbacks run after owner, admission and ring guards
are released, allowing normal synchronous ARP/ND replies to enqueue safely.
The RX IPC channel also belongs to its receive key epoch. Publishing retained
EAPOL work retires the actual consumer and producer before any native wait,
discarding already-queued old-key copies. Native completion refreshes both
endpoints only for the current open epoch; an unchanged current channel is
preserved. Successful rekey cannot leave a stale packet in a persistent IPC
consumer even when a stack callback performs the replacement reentrantly.

Each RFH packet copy also records the immutable receive key/association epoch,
or a closed-port capture. This differs from the final association publication
generation. A packet copied closed or under an older key cannot later enter
the reorder/PN owner after M4 or a key receipt. Initial ordinary data is dropped
without PN commit even when it shares a DMA drain with genuine EAPOL. Native
data/reorder notifications must carry the current capture epoch; original
management frames still pass the existing peer/channel/PHY/PMF control checks.

Association and authenticated changed-key processing reserve a closed receive
epoch before any native wait. After the genuine reply's terminal TX receipt,
the single-RFH owner issues source-defined MLD `IWL_MLD_RXQ_EMPTY` type0:
20-byte TRIGGER_RX_QUEUES_NOTIF command, queue mask1, opaque count8,
three reserved bytes and monotonic cookie. Its exact12-byte native echo,
including queue-prefix extent/type/reserved/cookie, proves the completed RFH
prefix. An empty command ACK, drained host ring or caller boolean cannot open
the port. Old data is discarded, bounded original management controls remain
effective, and even a same-drain suffix copied while closed stays closed after
the marker. This is distinct from type1 DEL_BA and MVM's16-bit internal prefix.

Only the matching native prefix proof and current source/PCI fence can commit
the new epoch. Failed/malformed/cancelled waits retain their reservation and
cannot replay a command or reconstruct logical completion from a late echo.
The already-proved DMA-stop/BME-clear restart clears uncertainty; it never
turns an old packet into a new capture. A separate cloned atomic receive token
follows staged Ethernet through its final callback, so a delayed old output
does not inherit a replacement key epoch. No owner/ring lock is needed at that
callback. Discarding frames here does not prove MAC/FIFO RF quiescence.

Native notification storage never silently evicts an earlier control. More
than256 unconsumed notifications is terminal and closes receive admission,
while the retained resource/uncertain-epoch policy remains in force. This
bound counts firmware packets rather than RFH buffers: one completed buffer
can carry several aligned packets. A later matching marker cannot authorize
an epoch whose original peer-loss/PHY/PMF prefix was lost to overflow.

Two native source transport smokes and seven Sc composition smokes exercise
real registry revocation/reinstall, executable/PNVM/PCI loss during held M4,
unchanged DMA ownership, actual Open/WPA2 kernel DHCP/IP, delayed output,
reentrant TX/ring-full behavior, and closed M4/marker copies followed by fresh
same-PN data. Two exact EMPTY-marker transport smokes cover native request
geometry, ACK-only/stale/malformed proofs, closed same-batch suffixes and
cancellation; a Connection regression checks old/closed reorder/PN isolation.
An IPC regression retains a genuine queued packet across an authenticated
GTK exchange from the real callback seam, including cancellation during its
native reply wait, then verifies an empty successor consumer and fresh data.
A packed-RFH burst regression places bound peer loss before300 notifications
and a matching EMPTY echo; overflow cannot commit that receive epoch.

This section creates no platform SAR, antenna measurement, calibrated
power or live-regulatory authority for Gen3. It enables no alternate MAC/STA/
TLC/key payload profile. Physical executable/PNVM/native-receipt acceptance,
RF quiescence and hardware validation remain separate. Primary ordering and
marker layouts are Linux `mld/rx.{c,h}` (`iwl_mld_sync_rx_queues` and
`iwl_mld_handle_rx_queues_sync_notif`) and `fw/api/rx.h`.

### 3.23 Per-profile remaining software inventory

This inventory follows local Linux `cfg/{22000,ax210,bz,sc}.c`, `mvm/{ops,sta,
link,mld-mac,tx,mac80211}.c` and `fw/api/{mac-cfg,sta,tx,rs}.h`. Actual NVM,
firmware command tables/services and band-qualified regulatory authority bound
each feature; a Linux chip name or helper structure does not grant a capability.

| Profile | Implemented reachable software | Remaining software gates |
|---|---|---|
| AX200 CC / exact AX201 Qu/QuZ API77 MAC/RF profiles (Linux Qu PCI IDs 0x02f0/0x06f0/0x34f0/0x3df0/0x4df0/0x43f0/0xa0f0, §3.26) | Exact deferred native PCI/API77 source selection, context-v1 boot, NVM/defaults, published station netdev/worker and current-authority IPC/stack integration; passive scan, real Open/WPA2 MLME, separately qualified legacy20 or WMM/HT20/SISO (with §3.28 RX LDPC/STBC1), §3.33 host WPA3-SAE with PMF, §3.34 tag5 HT TX LDPC/TX STBC, §3.36 tag5 HT40, §3.37 tag5 NSS2, §3.38 tag5 VHT80, §3.39 tag5 VHT160, signed v5 SAR/power, DCF/EDCA/TLC, native staged RX A-MSDU, M4/native keys/RX epochs/rekeys and encrypted data, beacon-loss/AP-close detection, local receipt-fenced retirement preceded by §3.25 over-air leaving deauthentication. Software-validated continuation: tag3 BE/TID0 firmware-managed TX BA/eight-packet pipeline, recipient BAID TIDs0–7/window32/native reorder/DEL_BA key/close fences; bounded native GTK replay history and receipt-fenced reconnect restoration, extended in §3.30 to cross-peer/cross-index GTK restore, safe same-peer PTK reuse and a radio-scoped ledger across native owners; §3.31 generic tag5 feature programs with per-TID QoS queues for all four ACs; §3.29 firmware/transport recovery and non-WoWLAN system suspend/resume. Also software-validated: §3.24 tag4 negotiated unicast-local nested recipient A-MSDU-in-A-MPDU with complete bundles before sequence/PN ownership. | Qualified active probes (§3.40), alternate ML BAID (§3.41), bounded TX A-MSDU (§3.43), HE (§3.44), SAE-EXT-KEY (AKM24)/WPA2 PMF/public HE/VHT metadata (§3.45), multiple-RX/RSS ownership (§3.52) and idle periodic-scan offload (§3.55) are software-validated. Legacy20 AP is §§3.70–3.71; P2P (§§3.75–3.79) and WoWLAN (§3.80) are implemented pending validation. The D3 ARP/NS/GTK-rekey offloads are not implemented. The reboot-persistent history proposal is inapplicable (§3.30). Exact command contracts, distinct measured emitting-program inputs and physical acceptance remain required. |
| AX210/AX211/AX411 and Bz/BE200 Gen3 transports | Context-v2, generation-selected completion layouts, firmware/PNVM/native boot and MLD helpers. Software-validated continuation: source-selected command-ID header0/explicit RLC2, receipt-fenced TVQM/BAID retirement, retained actual executable/PNVM/PCI authority and immutable DMA-copy receive/publication epochs. | Exact API89 Ty/So/Ma MAC/link/STA/TLC/key ownership (§3.57) and exact BzB0 FM/WH core103 admission (§3.58) are software-validated. Sc conversation tests do not establish another family's ABI or hardware. The common current-policy owner is §3.46 and optional native BIOS/AP power is §3.47; exact chip ABI and execution of its supplied platform facts remain separate. |
| Sc c103/BE211 MLD station profile | Deferred retained native publication, actual station/management/data/Open-WPA2-SAE conversations, legacy/HT/VHT to80MHz, key/BA/reorder and userspace SME/port ownership in the existing profile. Native optional BIOS/AP power (§3.47), negotiated PMF/AKM24 (§3.48), HE20/40/80 (§3.49), bounded native TX A-MSDU (§3.51), and §§3.21–3.22 header/TVQM, positive BA response/RX-marker retirement, retained executable/PNVM/current-PCI publication and copy-time key epochs are software-validated. | The §3.46 current host-policy/MCC/EDCA and retained stop/close owners are software-validated; Gen2 §3.45 retains its independent owner evidence. Scheduled scans (§§3.53, 3.61), 160MHz (§3.62), 6GHz/EHT/320MHz (§§3.63–3.65, §3.67), the non-AP MLD (§3.66), AP (§3.68) and P2P (§§3.73–3.79) are separate owners and must not be inferred from single-link Sc fixtures; multiple active MLO links and P2P are pending validation. Non-WoWLAN system suspend/resume is §3.29. Physical RF acceptance remains separate. |
| Other advertised PCI/firmware combinations | Identification/firmware selection where defined, including the Linux So/Ma/Bz IDs added in §3.26; 0x7df0 is identification-only (Linux 7.3 `pcie/drv.c` claims no 0x7DF0) and exact admission rejects it | No fallback admits an unknown command table, calibration profile, topology or PHY width. They need their exact source-backed authority/command/receipt/lifetime path. |

MLO/EHT/320MHz is hardware-inapplicable to Wi-Fi6/6E AX2xx devices; Wi-Fi7
Bz/Sc EHT, 320MHz and MLD are §§3.64–3.66. Six-GHz is hardware-inapplicable
to AX200/AX201; supported 6E/7 parts use the band-qualified HE/security/power
admission in §§3.63 and 3.67. Platform SAR/antenna measurements,
firmware/board identity and silicon/RF acceptance are external inputs; they
cannot be filled by software defaults or counted as completed code.

### 3.24 Negotiated native Gen2 nested recipient aggregation

This section has15 registered native Rust tests. It applies only to §3.19's
exact API77 HT20/SISO/TLC_OFFLOAD43/Qu48 RX API4 profile with either the
legacy ADD_STA BAID path or the CONFIG v1/v2 continuation in §3.41. It adds
recipient A-MSDU-in-A-MPDU for TIDs0–7/window32, retaining the existing
BE/TID0 firmware-managed TX pipeline.
It enables no host-built TX A-MSDU, extra TX queue, wider PHY, additional NSS,
additional RFH queue. §3.41 changes only allocation/removal envelopes; the
retained nested-bundle and PN/reorder ownership is shared.

`gen2_nested_ba_transmit_power_request().await` returns provisioning metadata
for `iwlwifi/mvm-api77-ht20-siso-wmm-nested-ba-power-v4-<MAC>.bin`, without
measured limits. NIPW remains64 bytes/wire version1; byte46 must be emitting
program tag4. Its exact new binding domain is
`NARF Intel MVM API77 qualified HT20 SISO MCS0-7 SGI20 WMM-BE TID0 TX-BA pipeline8 RX-BA32 nested-AMSDU3839 control power v4`.
All existing actual PCI/NVM/executable/SMBIOS inputs remain included. External
qualification must cover the complete tag3 program plus the negotiated nested
recipient/control behavior. Tag3 never authorizes it. The native loader first
tries this distinct signed asset for a compatible HT/BA offer; only an actual
NotFound retains the existing tag3 program. Unsigned, malformed, mismatched or
revoked tag4 fails before native PHY/queue publication. No board measurement,
SAR fallback or autonomous-emitter allowance is invented.

The retained original ADDBA request must set the A-MSDU-permitted bit. The
driver sets the corresponding positive response bit only under current tag4
qualification, the checked API4/TLC43 profile and the actual peer request.
The existing exact ADD_STA48 status/unique BAID receipt and actual terminal
management-response TX receipt precede activation. Native resource refusal
sends a negative response with that bit clear. Exact repeated requests retain
the same permission and BAID; changed live agreements cannot replace them.
Linux `mvm/mac80211.c` advertises SUPPORTS_AMSDU_IN_AMPDU and
`net/mac80211/agg-rx.c::ieee80211_send_addba_resp` defines this response bit.
The existing native recipient ADD_STA request is unchanged. TLC's `amsdu`
field concerns TX A-MSDU and remains disabled; it is not an invented RX enable.

`mvm_ba_bundle.rs` retains original API4 packets in a complete raw bundle per
native TID/BAID before insertion into sequence reorder. A bundle requires an
explicit index0 prefix, consecutive low7 indices through LAST, matching
original SN/TID/FC/QoS/CCMP IV, at most128 subframes, at most3839 reconstructed
A-MSDU bytes including original subheader/padding accounting, and a100ms
partial deadline. Native recipient MPDUs remain FromDS/unicast to the local
station, with source station/AP/channel/key/MIC/PHY/header facts checked before
storage and again on release. Group-addressed nested subframes remain closed;
this bounded profile supplies no inferred outer-unicast/PTK identity for them; §3.32 records why group-addressed
nested RX is inapplicable.

Linux `mvm/rxmq.c::iwl_mvm_reorder` explicitly forbids trusting a non-LAST
subframe's NSSN, which can already point past its not-yet-delivered suffix.
Only a complete bundle enters the shared reorder owner seeded by the actual
peer SSN; only LAST's NSSN can advance it. Other TIDs retain independent
incomplete bundles. Native C2/C3 advances and hole expiry discard a partial
whose SN has been passed. Missing/foreign/malformed suffixes, an invalid native
MPDU envelope, index gaps, changed identities, expiry or excess extent never
publish a prefix or commit its PN. Ordinary native packets use one-item bundles
and retain the same response-bound BA/header semantics. A station-wide512KiB
raw-copy budget covers incomplete, reordered and released bundles; duplicate,
old, retirement and clear paths release accounting with the exact owned copy.
An exceeded bound closes admission and retains uncertain native DMA.

Released complete bundles feed the existing §3.18 complete-only deaggregation
owner before host replay publication. It validates every original inner
Ethernet/control/VLAN/source bound against a cloned replay state and commits
only a fully valid aggregate, with no header normalization. Thus sequence
reordering precedes deaggregation and PN admission, and every subframe of one
authenticated MPDU can share exactly its PN without granting ordinary replay.
Normal or live-session BlockAck QoS policies remain checked on original bytes.

DELBA, key replacement, local close and terminal failure retain the existing
queue/TX-permission/BAID removal/RX-marker order and current source/power/PCI/
generation/key-epoch fences. Incomplete and reordered host copies cannot cross
retirement or reopen IPC/stack admission. Cancelled or uncertain positive
response/retirement waits stay with the retained native worker and DMA owner.
No command ACK alone establishes RF quiescence or MAC/FIFO/key-retirement proof.

The `drivers/wireless/iwlwifi/gen2/nested` cases cover retained Open/WPA2
DHCP/IP with the real native TX pipeline and close, all recipient TIDs and
4095→0, non-LAST NSSN, independent interleaving, malformed native middle and
suffix/inner-control rejection without PN consumption, tag3/peer-consent
isolation,3839/3840-byte and128-subframe boundaries, timeout, rekey/DELBA/close,
held positive-response ownership, current firmware/power/policy revocation,
original BlockAck policy/duplicate dialogs, signed tag4 identity, and raw-budget
release on reorder duplicate/drop. Expected packets and the independent AP's
CCMP authentication remain native Rust. Physical firmware deaggregation,
qualification, RF and external interoperability acceptance remain outstanding.

### 3.25 Gen2 over-air leaving deauthentication

A host `disassociate()` of a completed API77 Gen2 station (phase
`DataPrepared`) follows Linux `net/mac80211/mlme.c::ieee80211_set_disassoc`
with `tx=true`, as reached from `ieee80211_mgd_deauth` for a local cfg80211
disconnect. The close owner first drops queued host Ethernet (mac80211's
`ieee80211_flush_queues(drop=true)`), then `mvm_assoc.rs::deauthenticate_using`
transmits one 26-byte Deauthentication (FC `0xc0`, DA/BSSID = current AP,
host-assigned management sequence, reason 3 `WLAN_REASON_DEAUTH_LEAVING`) on
the existing station management queue at the AP's lowest basic rate and
waits for its terminal TX_CMD receipt (the second `ieee80211_flush_queues`)
before `release_legacy_data` issues any disable-TX, key-removal, BA, queue,
MAC, link or peer retirement command. The association, peer, queue and keys
are still installed while it is sent; the frame is unprotected because this
profile negotiates no MFP.

The emission keeps the link's power qualification continuously: current
host policy and the applied signed power program are rechecked on every
poll (`qualified_closing_transmit`). `runtime.rs::transmit_closing` is the
only publication allowed after host stop, and only for this close-owned
frame. If current emission authority is already absent the close stays
local (Linux `tx=false`) and no frame is published. A validated terminal
TX_CMD without ACK (`TX_FAILED`) is a complete receipt and local teardown
continues. Revocation or a missing receipt while the frame is in flight is
uncertain emission: the owner fails and retains its queues, keys and DMA.
Peer-initiated deauthentication/disassociation and beacon loss remain
terminal without a reply frame.

`drivers/wireless/iwlwifi/gen2/interface` smokes check the exact frame bytes
and that it precedes every close command in the Open, WPA2 and HT
conversations (and the BA/nested/reconnect suites sharing that actor), an
unacknowledged frame (`TX_STATUS_FAIL_LONG_LIMIT`) still retiring locally,
a revoked-policy local close without emission, and in-flight revocation
quarantining the owner.

### 3.26 Gen2 Qu PCI latency classes and remaining PCI identities

Linux 7.3 `pcie/drv.c` ("Qu devices") binds seven Qu/QuZ PCI IDs to three
`cfg/22000.c` MAC configurations. `gen2_profile.rs::select` admits each with
exactly its source-defined integrated SoC latency class, and the match
table/`PCI_DIDS` in `mod.rs` claim all seven:

| PCI IDs | Linux mac_cfg | xtal / LTR delay | `SOC_CONFIGURATION` v2 flags |
|---|---|---|---|
| 0x02f0, 0x06f0 | `iwl_qu_mac_cfg` | 500 µs / 200 µs | `LTR_APPLY_DELAY_200` (4) |
| 0x34f0, 0x3df0, 0x4df0 | `iwl_qu_medium_latency_mac_cfg` | 1820 µs / 1820 µs | `LTR_APPLY_DELAY_1820` (12) |
| 0x43f0, 0xa0f0 | `iwl_qu_long_latency_mac_cfg` | 12000 µs / 2500 µs | `LTR_APPLY_DELAY_2500` + `LOW_LATENCY` (10) |

Flags follow `fw/init.c::iwl_set_soc_latency` and `fw/api/system.h`: the LTR
delay enum sits in bits 2..3 and `LOW_LATENCY` is set only for
`low_latency_xtal` configurations (the medium class has none). MAC/RF
stepping, firmware prefix and every later station gate are unchanged; all
seven IDs use the same exact Qu/QuZ JF/HR API77 images. Smokes in
`context_v1_tests.rs`, `mvm_boot_tests.rs` and `bootstrap_tests.rs` cover
the class table, the emitted SoC bytes and exact discovery for each ID.

0x7df0 remains identification-only: Linux 7.3 claims no 0x7DF0 and exact
admission rejects it. The Linux "So devices" 0x7A70/0x7AF0/0x51F1/0x7F70,
"Ma devices" 0x2729 and "Bz devices" 0x7740/0x4D40 and subsystem-qualified
0xA840 are in the match table/`PCI_DIDS` with their sibling MAC
configuration (So -> so-a0, Ma -> ma-b0, Bz -> bz-a0 firmware ladders and
completion formats). 0xA840 is claimed only for the 31 subsystem IDs in
`BZ_A840_SUBSYSTEMS` (`pci_subsystem_claimed` in `probe`).
`smoke_iwlwifi_gen3_linux_pci_ids_are_claimed` covers the table. A PCI ID
reaches identification, firmware selection and Gen3 transport; station
admission is decided by the exact MAC/RF profile gates of §§3.57–3.58, not
by the ID. Linux 8000/9000-series IDs are outside this driver's AX2xx/BE2xx
scope.

### 3.27 Offload inventory and checksum offload

Linux enumerates the following offloads for these families:

- **TX checksum offload (implemented)**: every 22000/AX210/Bz/Sc `mac_cfg`
  base sets `IWL_TX_CSUM_NETIF_FLAGS` (`iwl-config.h`). `csum.rs::prepare_tx`
  follows `mvm/tx.c::iwl_mvm_tx_csum` / `mld/tx.c::iwl_mld_get_offload_assist`
  for the non-A-MSDU case: L4 checksum field reset to zero, `offload_assist`
  `L4_EN` (bit 6) and IP-header offset 4 words (the RFC 1042 SNAP header);
  The bounded Gen2 A-MSDU sender (§3.43) batches only frames whose checksums
  are already complete; packets requesting checksum assistance retain this
  single-MSDU path.
  `DataQueue::send_assisted` adds the MAC-header size (bits 8..12) and pad
  (bit 13) for every frame. It also accepts `AMSDU` (bit14) only alone,
  with a26-byte QoS header whose A-MSDU-present bit agrees; other assist
  bits are rejected. The pre-AX210
  16-bit and AX210+ 32-bit TX_CMD layouts are both filled. NARF's frame-ring
  contract requires validation instead of Linux's WARN/`skb_checksum_help`
  fallback: only an unfragmented IPv4 or extension-header-free IPv6 TCP/UDP
  packet of the requested kind is admitted (`csum::tx_admissible` at netdev
  enqueue); TSO and VLAN requests remain refused. The Gen2 worker
  (`mvm_device.rs`, single and BA-pipeline batches) and the Gen3/Sc queue
  owner (`device.rs::progress_transmit` -> `Connection::try_enqueue_assisted`)
  carry the assist bits to the real data queue. Checksum offload does not
  change the emitted PPDU, so no emitting-program qualification changes.
- **RX checksum offload (implemented)**: pre-AX210 (Gen2) uses the MQ
  descriptor `l3l4_flags` (offset 10) exactly as `mvm/rxmq.c::iwl_mvm_rx_csum`:
  `TCP_UDP_CSUM_OK` plus `IP_HDR_CSUM_OK` for IPv4, or an IPv6/IPv6-frag L3
  type. The firmware L3 classification must agree with the delivered
  EtherType and L4 must be a whole TCP/UDP packet. AX210+ uses
  `FH_RSCSR_RPA_EN` and the v3 `raw_xsum` (`mld/rx.c::iwl_mld_rx_csum`,
  `CHECKSUM_COMPLETE`); pre-Bz hardware's sum excludes the SNAP header and
  Bz+ includes it (`iwl_mvm_create_skb`). `csum::rx_meta_complete` turns the
  complete sum into a verdict like `__skb_checksum_validate_complete`
  (remove SNAP/IP header contributions, add the pseudo header, require
  `0xffff`), so a sum with different coverage fails closed. Verdicts are
  reported only for a directly delivered non-A-MSDU MPDU (A-MSDU subframes,
  deferred and reordered copies carry no verdict) through
  `narf_net::RxMeta` on the RX frame ring (`LegacyReceive::Checked`, Gen3
  `Connection::receive_packet_checked`). Both netdevs advertise
  `csum::OFFLOADS` via `Interface::offloads` and `iface::set_offloads`.
  `drivers/wireless/iwlwifi/csum` smokes cover assist bits/field reset,
  refusal of mismatched kind/fragments/truncation/TSO, the l3l4 verdict
  table and fail-closed complete-sum verdicts. Hardware checksum results
  on silicon remain unmeasured.
- **Scheduled-scan offload (implemented)** (PNO): `mld/mac80211.c` advertises
  `max_sched_scan_*` and `iwl_mld_sched_scan_start`. Idle Sc, Gen2, API89
  and Bz periodic scans and associated Sc/Bz MLD coexistence are §§3.53–3.61.
  D3 net-detect is not advertised (§3.80).
- **TSO** is not a firmware offload: `mld/tx.c::iwl_mld_tx_tso_segment`
  segments in the driver into A-MSDUs, so it is part of TX A-MSDU.
- **ARP/NS and GTK-rekey offloads** exist only in D3 (`mld/d3.c`,
  `fw/api/offload.h`) and are part of Wake-on-WLAN. The Gen2 WoWLAN owner
  (§3.80) sends no ARP/NS address and does not offload GTK rekeying.

### 3.28 Gen2 HT20 receive LDPC and STBC

Linux `iwl-nvm-utils.c::iwl_init_ht_hw_capab` advertises
`IEEE80211_HT_CAP_LDPC_CODING` and one RX STBC stream for every rf-hr/rf-jf
configuration (`ht_params = { .stbc = true, .ldpc = true }`), and
`IEEE80211_HT_CAP_TX_STBC` only with more than one TX chain. The §3.19
HT20/SISO offer (`mvm_phy.rs::local_ht`, used by the association plan and
`phy_capabilities`) carries the same receive promises: HT capability
LDPC (bit 0) and RX STBC = 1 (bits 8..9), with TX STBC clear. The native RX
owner (`Profile::rx_rate`) admits rates-v2 `RATE_MCS_LDPC` (bit 16) and
`RATE_MCS_STBC` (bit 17) only as negotiated local receive coding; other
flag bits stay rejected.

Transmit coding is unchanged: TLC flags remain zero, so neither
`TLC_MNG_CFG_FLAGS_LDPC` nor `TLC_MNG_CFG_FLAGS_STBC` is set. TX LDPC
(Linux `rs-fw.c::rs_fw_get_config_flags` when the peer advertises LDPC) and
TX STBC (two TX chains plus peer RX STBC) change the emitted PPDU and need
their own qualified emitting program, which §3.34 defines. Receive coding
does not alter emission, so the tag2–4 programs are unaffected.
`smoke_mvm_ht20_rx_ldpc_and_stbc_are_advertised_and_admitted` checks the
offer bits, unchanged TLC flags, admission of LDPC/STBC/both and rejection
of HE dual-carrier (bit 18) and beamformed (bit 19, no TxBF capability
is advertised) rates.

### 3.29 Firmware recovery and system power management

**Gen2 recovery.** Linux restarts a failed device from the error path
(`mvm/ops.c::iwl_mvm_nic_error` -> `iwl_mvm_nic_restart` ->
`iwl_mvm_restart_cleanup` -> `ieee80211_restart_hw` -> `iwl_mvm_up`).
`mvm_station.rs::Owner::recover` performs the same transport restart on a
failed owner: `Hardware::restart` acknowledges the DMA stop, clears bus
mastering, replaces every RX/command/queue allocation and reloads the
retained executable through ALIVE; the owner then retires installed keys
into the PN history (the stop is stronger proof than key REMOVE plus the RX
marker), rebuilds scan/channel/peer/queue/power contexts, and reruns unified
NVM plus the BT/SoC/power defaults (`configure`). Unlike mac80211's in-place
reconfiguration no association is replayed: the station returns to
`Configured` and the SME must rejoin. The restarted device must report the
same MAC and NVM channels/chains/PHY; the pre-failure identity remains the
reference across rejected attempts, and any failure leaves the owner failed.
The netdev (`mvm_device.rs`) runs `Operation::Recover` as retained control
work before the next scan of a terminal station (polled under the
non-master boot authority because BME is off until ALIVE); a dropped waiter
cannot cancel it and a concurrent operation cannot start. A terminal
publication with exhausted generation is never recovered.

**System suspend/resume (Gen2 and Sc).** Linux `iwl_pci_suspend`/`resume`
without WoWLAN: mac80211 quiesces the station (`ieee80211_mgd_quiesce`
sends the leaving deauthentication), then `iwl_mvm_mac_stop` /
`iwl_mld_mac80211_stop` stop the transport. Both netdevs register an
`narf_power::system_pm::AsyncSystemPm` hook (it needs the scheduler and
interrupts, so it is not a `DevicePmOps` callback). Suspend runs the ordinary
close owner (Gen2 §3.25 deauthentication and receipt-fenced retirement; Sc
`disassociate`), then `Hardware::stop_for_suspend` follows
`_iwl_trans_pcie_gen2_stop_device`: mask interrupts, stop the bus master and
wait for its acknowledgement, software-reset the NIC (CSR_RESET bit 7, or
GP_CNTRL bit 31 on Bz+) and clear PCI bus mastering. The netdev stays down
and refuses control while suspended; a repeated suspend is idempotent.
Resume restarts firmware and replays runtime configuration through the
recovery owners above (Gen2 `Owner::recover`, Sc `Device::recover`); the
station starts unassociated. A failed resume stays suspended/terminal and
may be retried. WoWLAN (firmware staying powered in D3) is §3.80.

**Runtime PM (inapplicable).** Upstream iwlwifi has no runtime-PM path for
these devices: the D0i3 runtime-suspend implementation was removed from
Linux (v5.4, "iwlwifi: remove all the d0i3 references" series) and
`pcie/drv.c` `iwl_dev_pm_ops` provides only system-sleep and hibernation
callbacks. Idle power is the firmware power-save program (`POWER_TABLE`),
which this driver already programs. There is no Linux behaviour to follow.

`drivers/wireless/iwlwifi/gen2/recovery` smokes cover AP-close failure
followed by restart, rejoin and DHCP, changed-NVM rejection and retry,
dropped-waiter retention, suspend with deauthentication before teardown,
idle suspend, failed and successful resume, and resume-after-suspend
rejoin with DHCP. `smoke_sc_system_suspend_leaves_bss_and_resume_restarts`
covers the Sc path. RAM fixtures model the stop/ALIVE half of the restart
(`runtime::model::restart`); the native stop/restart register sequences and
D3 transitions need silicon validation.

### 3.30 Key-history restore and PTK reuse

The retained Gen2 key ledger (§3.20) keys PN floors by key material digest.
`mvm_security.rs::restore_retired` decides what retired history permits for
newly authenticated material with the same fingerprint:

- **Cross-peer / cross-index GTK restore**: after an initial four-way
  exchange a retired GTK may be reinstalled from another AP or at another key
  index. Replay floors are per key material, so the maximum committed TID
  floor carries over (Linux `sta.c` single install RSC); a higher fresh RSC
  is kept. The ledger entry moves to the new peer/index so retirement finds
  it. A group rekey may still not reinstall retired material.
- **Safe PTK reuse**: a retired PTK may be reinstalled only from the same
  peer at index 0. Host per-TID RX replay floors are restored instead of
  reset, and the firmware TX PN (`transmit_seq_cnt`, key command bytes
  68..76, as `iwl_mvm_send_sta_key` passes `tx_pn`) starts above an upper
  bound of every PN the old installation could have used: its install PN
  plus each protected MPDU the transport published while it was installed
  (`Hardware::protected_transmits`; retries reuse their PN). No CCMP nonce
  repeats. Live entries, role changes and cross-peer PTKs remain refused.
  An identical active key is still not reinstalled (KRACK defence).

`smoke_gen2_key_history_restore_policy_cross_peer_index_and_ptk_reuse`
covers the policy table and key-command bytes; the existing reconnect
smokes cover the native same-peer GTK conversation.

**Cross-owner ledger.** A native owner adopts the retired-key ledger a
previous owner of the same radio (station MAC) left behind when it is
configured, merging by fingerprint (floors and TX bounds only rise; an entry
stays reusable only if both copies are retired), and hands its ledger back
when dropped (`Context::adopt_ledger`/`Drop`). A later owner after
re-probe/rebind therefore never restarts from an empty history. Entries
hold fingerprints and counters only. At most four radio ledgers are kept.
RAM fixtures share one MAC and do not adopt ledgers;
`smoke_gen2_key_history_ledger_crosses_native_owners_of_one_radio` covers
the ledger directly.

**Reboot boundary.** Linux retains active key/replay state in memory:
`net/mac80211/key.c::ieee80211_key_alloc` initializes CCMP receive PN from
the supplied sequence/RSC, `ieee80211_key_link` refuses an identical active
key reinstall, and `ieee80211_key_free_common` destroys the key with
`kfree_sensitive`. Iwlwifi's `iwl_mvm_mac_set_key` restores the live
mac80211 per-TID counters during a firmware restart. This is runtime state,
not a disk/TPM key-history ledger across a complete system reboot.

After reboot the station establishes a new authenticated RSNA using a
fresh securely sourced handshake nonce; the initial GTK receive floor
comes from the MIC-verified message3 RSC. NARF's shared security contract
requires owner-lifetime retired-key history, current key/counter
preservation, and fresh nonces, without a cross-boot persistence requirement
(`wireless/specification/spec.md` §3.4.2). The `persistent_key_history` row
therefore describes an inapplicable additional hardening proposal, not a
missing Linux/board feature. No persistent-store authority is invented.
Within one boot the ledger above still survives every owner of the radio,
including firmware reset, recovery and rebind, with unchanged PN/reuse
fences.

### 3.31 Generic feature programs and per-TID QoS queues

Every additional emitting feature needs its own externally measured power
program. Instead of a new hard-coded tag per feature, `mvm_power.rs` defines
a generic tag5 program: the tag2 HT20/SISO/WMM base plus exactly the
`feature` bits it names (`BA`, `NESTED_BA`, `QOS_TIDS`). The asset name
(`mvm-api77-ht20-siso-wmm-features-<bits>-power-v5-<MAC>.bin`), the binding
domain (`NARF Intel MVM API77 qualified HT20 SISO MCS0-7 SGI20 WMM feature
program power v5` followed by the bit set) and NIPW record bytes 62..64 all
carry the exact set, so one set never authorizes another; empty, unknown or
`NESTED_BA`-without-`BA` sets are refused. tag3/tag4 map onto the same bits
for BA checks. The native loader tries the tag5 program for the offered
feature set first and keeps the narrower program only on an actual
NotFound; an unsigned, malformed or revoked tag5 asset fails.

`QOS_TIDS` (rows other_qos_ac_tx/other_qos_tid_tx) follows Linux DQA
(`mvm/sta.c::iwl_mvm_sta_alloc_queue`, one queue per RA/TID): data
preparation allocates SCD queues for TIDs 1..=7 next to TID0 with the
same receipt-fenced `SCD_QUEUE_CFG` owner, and close removes each by its
exact receipt. Ethernet frames take their 802.1D priority from the IPv4 TOS
/ IPv6 traffic-class DSCP exactly as `cfg80211_classify8021d` (RFC 8325
table) and an AC that requires admission control downgrades VO->VI->BE->BK
like `ieee80211_downgrade_queue`. Each TID keeps its own QoS sequence
counter and its frames carry that TID in QoS Control. The firmware-managed
TX BA pipeline stays BE/TID0 (other TIDs keep TX aggregation disabled in
ADD_STA) and batches only TID0 frames; other TIDs are sent singly on their
own queue. Without a tag5 `QOS_TIDS` program all traffic stays on BE/TID0.
`drivers/wireless/iwlwifi/gen2/qos` smokes cover the tag5 record/name/
binding table, classification and ACM downgrade, the 9-queue allocation,
EF/AF41/CS1/CS3/CS6/AF21/BE traffic on its TID queue with DHCP, ordered
close removing all nine queues, and the tag2 fallback. Measured tag5
programs and air validation remain external inputs.

### 3.32 Group-addressed QoS receive

Group-addressed data is never covered by a Block Ack agreement (IEEE
802.11-2020 10.25 applies BlockAck only to individually addressed QoS data)
and Linux `mvm/rxmq.c::iwl_mvm_reorder` never reorders multicast. The Gen2
receive owner therefore ignores any BAID the firmware reports for a
group-addressed MPDU and delivers it on the non-BA path with its GTK replay
owner, accepting Normal or No Ack policy (mac80211 transmits group QoS data
with No Ack, which a BA-session policy check would drop). Linux mac80211
`__ieee80211_rx_h_amsdu` drops every group-addressed A-MSDU (the
CVE-2020-24588 class of injected subframes), so the native path drops them
explicitly too, nested in an A-MPDU or not. The group_nested_rx row
("group-addressed nested A-MSDU-in-A-MPDU RX") is therefore inapplicable:
there is no Linux behaviour that delivers such a frame.
`smoke_mvm_group_qos_bypasses_reorder_and_group_amsdu_stays_closed` covers No
Ack/Normal delivery with and without a BAID, rejection of group A-MSDU
subframes with and without a BAID, and unchanged unicast BA delivery.

### 3.33 Gen2 host WPA3-SAE and management-frame protection

Rows gen2_wpa3 and gen2_pmf. The Gen2 native owner joins a WPA3-Personal
BSS with host SAE, MFP-required association, the AKM 8 four-way exchange and
native IGTK/PMF state. Each step follows Linux and uses the shared APIs of
`wireless/specification/spec.md` §3.

- **SAE authentication** (`mvm_pmf.rs::authenticate_sae_using`). This follows
  mac80211 `ieee80211_auth` with wpa_supplicant `sme_send_authentication`/
  `sme_sae_auth` (`sae_pwe` 2). `JoinPlan::prepare*` with
  `SecurityMode::Wpa3Sae { pwe: Both }` admits the AP. The driver builds the
  `SaeSession` from its own entropy (H2E or hunting-and-pecking as
  `SaeJoin::h2e()` selects). The exchange then runs:
  `start_sae_authentication`, Commit, then `sae_authentication_response`
  for every AP Authentication frame of algorithm 3, which yields
  `Transmit` (Confirm, or an anti-clogging Commit) or `Associate`. The
  exchange is bounded by five frames.

  The temporary peer TX window has the same order as open authentication:
  ADD_STA MODIFY enables it, each frame waits for its TX_CMD receipt, and a
  MODIFY disables it before the result is published. Management sequence
  numbers are 0 and 1 for the SAE frames and 2 for association. An AP
  rejection status is published after the peer is disabled and retains
  nothing. A protocol failure, such as a Confirm that does not verify, fails
  the owner. The retained plan, its association request (RSNE with the SAE
  PMKID, RSNXE for H2E) and the PMK move to the association.
- **Association** (`associate_sae_using`). The plan's own request is sent
  (plus the WMM element when the HT20 profile is selected), and the same plan
  checks the response. `AssociationStatus::pmf` records MFP;
  `protected` uses `SecurityMode::is_rsn`.
- **Four-way exchange** (`secure_sae_using`). The retained PMK runs the local
  `security::Session` with `Akm::Wpa3Sae` (SHA-256 KDF, AES-128-CMAC MIC,
  descriptor version 0). Message 2 repeats the exact association-request
  RSNE (`Session::with_station_rsn`, as wpa_supplicant echoes
  `assoc_wpa_ie`; IEEE 802.11-2020 12.7.6.3). Message 3 must carry the IGTK
  KDE, whose IPN is parsed. Native PTK/GTK ADD_STA_KEY commands carry
  `STA_KEY_MFP` (bit 15), as `iwl_mvm_send_sta_key` sets it for `sta->mfp`.
  The IGTK is installed with MGMT_MCAST_KEY (group 0, 0x1f) v2: 52 bytes,
  `STA_KEY_FLG_CCM` for AES-CMAC, IGTK in the 32-byte field, key ID,
  station 0, and the IPN as `receive_seq_cnt`. This matches
  `iwl_mvm_send_sta_igtk`, which uses v2 because 22000 devices have the new
  RX API. The IGTK is installed before the RX epoch marker and the peer
  re-enable. Linux checks no status in the command response, so its receipt
  alone completes it. Identical material at the same index is never
  reinstalled.
- **PMF receive** (`mvm_pmf.rs::ap_disconnected`). This follows mac80211
  `ieee80211_drop_unencrypted_mgmt`, with `WLAN_STA_MFP` set at association,
  and `ieee80211_crypto_aes_cmac_decrypt`:
  - An unprotected unicast Deauthentication or Disassociation is dropped.
  - A protected one ends the association only when firmware reports
    station0 CCM decryption with a valid MIC (the data path's
    `0xa4c` status) and its CCMP PN advances a dedicated management replay
    counter. The counter resets with fresh PTK material; a reused PTK
    starts at its highest restored data floor.
  - A group-addressed frame needs a valid BIP-CMAC-128 MMIE under the
    installed IGTK. The host `mfp::MfpKeyStore` adopts the IGTK after its
    native receipt and RX epoch, with `rx_pn` set to the KDE IPN.

  Dropped frames change no state. The same rule applies during native RX
  key epochs.
- **Teardown**. The §3.25 leaving Deauthentication sets Protected once a
  PTK is installed. Gen2's new TX API reserves no IV space (mac80211.c omits
  `PUT_IV_SPACE`), and the TX command leaves `ENCRYPT_DIS` clear, so
  firmware CCMP-encrypts with the station key (`iwl_mvm_set_tx_params`).
  Close removes the PTK and GTK, then each IGTK (MGMT_MCAST_KEY
  `STA_KEY_NOT_VALID`), then fences RX before queue removal. Firmware
  restart retirement also clears host PMF state.
- **Interface**. `Device::supports_sae_offload` reports the native key API.
  `associate` accepts `SecurityConfig::Wpa3 { password }`, which becomes
  `Credential::Sae`, and `station_join` runs SAE, association and the SAE
  four-way exchange.

The continuation in §3.45 adds WPA2-PSK with PMF (AKMs2/6) and
SAE-EXT-KEY group19 (AKM24), using the same native PMF/key owner. Beacon
protection (BIGTK) and SA Query remain the MLME owner's. The emitted PPDUs
are unchanged, so no new emitting program is needed.

`drivers/wireless/iwlwifi/gen2/pmf` smokes cover:

- the complete hunting-and-pecking and H2E conversations with an
  independently authored AP (its own `SaeSession`, SHA-256-KDF PTK,
  AES-CMAC MICs, GTK and IGTK KDEs);
- exact key flags and MGMT_MCAST_KEY bytes;
- dropped unprotected, undecrypted, forged-BIP and replayed-BIP frames,
  then disconnects on a valid protected deauthentication and on a valid
  BIP deauthentication;
- the protected leaving deauthentication with ordered PTK/GTK/IGTK/epoch/
  queue close;
- AP rejection, an unverifiable Confirm and an M3 without an IGTK;
- refusal of SAE without the key API and of mixing the WPA2/SAE
  credential owners, plus the legacy and PMF deauthentication rules.
  The additional AKM tests are described in §3.45.

### 3.34 Tag5 HT TX LDPC and TX STBC

Rows ldpc and stbc. §3.28 left two transmit-side HT coding options out:
TX LDPC and TX STBC. Each has its own tag5 feature bit (§3.31):
`TX_LDPC` = bit 3 and `TX_STBC` = bit 4. A signed program for exactly that
bit set must be selected before either can be used.

**Availability.** `select_station_offer` derives the bits an offer can use
from the observed AP and the NVM, following Linux `mvm/rs-fw.c::
rs_fw_get_config_flags` for the rf-hr/rf-jf `ht_params = { .stbc, .ldpc }`:

- `QOS_TIDS` is available on a selected WMM/HT20 offer.
- `TX_LDPC` is available when the AP's HT Capabilities set LDPC
  (`IEEE80211_HT_CAP_LDPC_CODING`).
- `TX_STBC` is available when the NVM has more than one valid TX antenna
  and the AP advertises Rx STBC.

**Program selection.** `Owner::feature_offers` lists every non-empty subset
of the available bits, widest first, each with BA added when the BA
profile is selected. The native power loader tries the signed program for
each set in turn. An absent program (NotFound) moves on to the next set.
An unsigned or invalid program fails without downgrading. If none is
found, the loader falls back to the narrower tag2/3/4 programs as before.
`feature_offer()` remains the `QOS_TIDS` set, and `select_feature_power`
accepts any listed set.

**Effects of a selected bit.**

- The local HT profile (`local_ht_for`) opts in to TX LDPC, a transmit
  choice that does not change the advertised RX LDPC bit.
- It opts in to TX STBC, which advertises HT Tx STBC (bit 7) as Linux
  `iwl_init_ht_hw_capab` does when there is more than one TX chain.
- The shared HT negotiation enables each option only if the AP's offer
  and response both carry the matching receive capability.
- The TLC config sets `IWL_TLC_MNG_CFG_FLAGS_STBC_MSK` (bit 0) and
  `IWL_TLC_MNG_CFG_FLAGS_LDPC_MSK` (bit 1) at offset 8 of the
  v2/v3/v4 payload (`fw/api/rs.h`).
- With STBC, the TLC chain mask is every valid TX antenna, as in Linux
  `rs_fw_set_active_chains(iwl_mvm_get_valid_tx_ant)`; SISO keeps one
  antenna.
- A beacon that drops the peer's LDPC or Rx STBC capability ends the
  link, like any other change to the retained HT profile.
- ADD_STA is unchanged: Linux sets no STA flag for these options.

`drivers/wireless/iwlwifi/gen2/coding` smokes run complete interface joins
and cover:

- TX_LDPC toward an LDPC peer (TLC flags 2, one chain), with an ordered
  close;
- TX_STBC (flags 1, chain mask 3) and the combined TX_LDPC|TX_STBC program
  (flags 3);
- an LDPC/STBC peer without a tag5 program (flags 0);
- refusal of each program toward a peer without the receive capability.

Measured programs and air validation remain external inputs.

### 3.35 Remaining-row blocker audit

This audit maps each Intel ledger row to the section that implements it.
Only `mlo`, `p2p` and `wow` remain in
`research/implemented-pending-validation.tsv`; the other rows below are
software-validated, leaving physical qualification.

**Implemented scope by row.**

- HT40, NSS2, VHT80 and Gen2 160MHz are §§3.36–3.39.
- **width_160 (closed).** Gen2 AX200/AX201 is §3.39. The admitted API89
  Ty/So/Ma, Sc and Bz core103 station owners are §3.62, retaining actual
  raw NVM width facts, correlated MCC/host span admission, native
  VHT/HE160 maps and receive-rate fences.
- **he (closed).** Qualified Gen2, Sc, exact API89 Ty/So/Ma and BzB0
  FM/WH core103 HE20/40/80 (§§3.44, 3.49, 3.57–3.58), including the
  source-correct MLD/MVM rate namespaces.
- **eht (closed).** §3.64 implements single-link native EHT on actual
  admitted Sc/Bz FM/WH core103 sources, with directional TLC/STA/RFH
  contracts and WPA3/PMF on existing native spans, including6GHz20. The
  admitted-profile baseline is complete independently of the optional,
  unadvertised4096QAM/extra-LTF/beamforming/puncturing enhancements.
- **width_320 (closed).** §3.65 implements actual RF/SKU/bandwidth/MCC
  admission, every constituent NVM/MCC/host fact, full-span power and
  native extended control-position/rate ownership.
- **mlo (implemented; validation pending).** §3.66 carries the single-link
  native MLD baseline plus multiple active links: further links through
  `associate_mlo`, EMLSR, advertised TTLM (dormant links and switch) and the
  public `mlo_connection()` report. §3.160 adds negotiated TTLM through
  Protected EHT Actions and advertises MLD Capabilities/Operations 0x0020.
  AP-initiated link removal is §3.161; station-initiated link addition by
  reconfiguration remains unadvertised. §§3.163–3.168 add 6 GHz further
  links, CSA, roaming, WoWLAN and EMLSR signal/load triggers, with the
  limits stated there. MLO,320MHz and EHT do not apply to AX200/AX201.
- **six_ghz (closed).** §§3.63–3.67 implement
  explicit actual NVM/UMAC/RFH/cache/policy band identity, v4/v5 channel
  tails, active PSC/RNR and native PSC/passive periodic discovery, shared
  SAE-H2E/PMF station planning through HE160/EHT320, response refinement
  within original offers, and live TPE replacement through fresh native
  AP-constraint receipts. AP power-type or PHY/channel changes require
  reassociation, following Linux; they grant no in-place mode-switch
  authority. Current host/NVM/MCC, source and terminal ownership apply.
  AX200/AX201 has no6GHz hardware.
- **gen2_sae_ext_key, gen2_wpa2_pmf.** §3.45 implements the native
  continuations: negotiated group19 SAE-EXT-KEY AKM24, and WPA2 PMF with
  AKMs2/6. The independent Sc continuations are §3.48.
- **sc_wpa2_pmf.** §3.48 wires negotiated AKM2/6 PMF through the native
  Sc key/controlled-port owner, including STA MFP, PTK/IGTK native flags,
  correlated IGTK receipts, ordered key/controlled-port RX epochs and the
  authenticated KDE IPN replay floor, with native PMF DHCP/IP, robust-frame,
  held-command revocation and closed-copy regressions.
- **sc_sae_ext_key.** §3.48 wires Sc group19 AKM24 admission and the
  complete H2E Commit/selector/confirm transcript, PMKID and station RSNXE,
  with the selected four-way HMAC-SHA256 hierarchy and native PMF/key
  receipts. SAE8 H2E/hunting-and-pecking and SAE-PK verification remain
  supported. Native positive and wrong-selector conversations cover it.
- **tx_amsdu.** §3.43 implements a bounded, separately qualified Gen2
  sender. Linux v7.2 sets `TX_AMSDU` for 22000
  (`mvm/mac80211.c`). The A-MSDUs come from mac80211
  `ieee80211_amsdu_aggregate` on fast-xmit/iTXQ frames, which requires
  hardware crypto, or from `mvm/tx.c::iwl_mvm_tx_tso` for GSO skbs. Their
  limits come from the firmware's `iwl_mvm_tlc_update_notif` per-TID
  `amsdu_enabled`/`amsdu_size`, and each A-MSDU TX command sets
  `TX_CMD_OFFLD_AMSDU`. With firmware CCMP the host builds plaintext
  subframes, using the shared structural encoder, and firmware assigns one
  PN to the complete MPDU. The sender intersects the negotiated peer,
  live TLC and actual FIFO bounds from §3.42, and requires tag5 bit512.
  NARF's net stack delivers single ≤MTU frames with no GSO, so this implements
  queue batching. Sc, exact API89 Ty/So/Ma and BzB0 FM/WH core103 senders
  are §§3.51 and 3.57–3.58. This row is closed for admitted profiles;
  refused source variants remain explicit. Stack TSO/GSO is separate.
- **active_scan_probes** is implemented for Gen2 by §3.40: a distinct
  exact-channel-set signed emitting program, native SAR and device-wide
  limits before scan publication, and per-channel NVM/MCC plus host-policy
  admission. Deployment qualification and physical RF acceptance remain.
- **ap (closed).** §3.68 implements the retained ordinary legacy20 AP
  common owner and actual Sc/Bz/API89 MAC/LINK/beacon/multi-peer key/queue
  adapters, with callback-free current source/administrative fences.
  §§3.69–3.71 add early group-key staging and the original Gen2/API77 MVM
  frontend with its tag7 power program. P2P roles are the separate `p2p` row.
- **p2p (implemented; validation pending).** §§3.72–3.75 implement bounded
  control-device discovery and unprotected management exchange for
  Sc/Bz/API89/API77. §3.76 adds the bounded GO9 peer/key/data and native NoA
  owner with exact host group PN reporting, and §§3.77–3.79 the CLIENT8
  association/data, public FRAME and REGISTER_FRAME owners plus GO
  CTWindow/OPPPS setters through the beacon-template NoA. The ledger row
  records P2P kernel tests failing on x86_64.
- **wow (implemented; validation pending).** §3.80 implements Gen2/API77
  22000 WoWLAN on the unified image (no separate D3 image is needed or
  loaded): exact-version `D3_CONFIG_CMD`/WOWLAN command admission, current
  PTK/GTK replay-floor handoff, D3 transport entry/exit, notification-based
  wake reasons and counter restoration or full restart. §§3.120–3.125 and
  §3.181 add GTK-rekey and protocol offloads, net-detect and API89/MLD
  WoWLAN; MLO is §3.166 and the module owners are §§3.172, 3.178.
- **ml_baid** is implemented for source-advertised API77
  RX_BAID_ALLOCATION_CONFIG v1/v2 (§3.41), retaining the existing host
  reorder and RX-marker retirement contract.
- **ax210_station_enablement, ax211_station_enablement,
  ax411_station_enablement, be200_station_enablement (closed).** §§3.57/3.58
  establish exact API89 Ty/So/Ma stations, including CDB AX411, and BzB0
  FM/WH core103; these four software chip rows are closed.
  Older Bz100, A0/GL/CDB and other unqualified source profiles remain refused.
  Physical RF/silicon acceptance remains separate.

**Shared contracts, external inputs and scope corrections.**

- **sched_scan_offload (closed).** Idle Sc, Gen2 API77, exact API89
  Ty/So/Ma and Bz core103 periodic profiles, plus associated Sc/Bz MLD
  coexistence, are software-validated. Retained requester/UID ownership,
  current MCC facts, home key/data progress and copied-publication retirement
  are covered in §§3.53–3.61. Linux MVM remains idle-only.
- **persistent_key_history** is inapplicable (§3.30): Linux and the shared
  NARF contract establish a fresh authenticated RSNA after reboot and
  retain replay/history state for the active owner lifetime. The existing
  stronger radio ledger continues across native owners within one boot.
- **live_regulatory_owner.** §3.46 retains the Gen3/Sc host-policy
  installation through configuration and the actual MCC span/power facts
  through later TX, RX, EAPOL/BA and copied publication. Applied MCC/geo facts
  and regulatory WMM clamping are retained; exact Gen3 chip admission remains
  separate from this common policy owner.
- **platform_power_owner.** §3.47 wires optional native BIOS SAR/geo/
  antenna receipts and legacy AP power ownership. Actual UEFI acquisition
  is separate.
  Linux permits unavailable/disabled profiles without a new Sc board
  prerequisite. Gen2 §3.11's signed qualification remains unchanged.

### 3.36 Tag5 HT40

Row ht40. Tag5 bit `HT40` = bit 5 (§3.31) selects 20/40MHz operation on
the AP's secondary channel. A signed program for exactly that bit set must
be selected first.

**Availability** (`select_station_offer`, `ht40_secondary`). The bit is
offered only when all of these hold:

- the offer is a selected WMM/HT offer;
- the AP's HT Capabilities set Supported Channel Width Set and its HT
  Operation names a secondary channel (SCA/SCB) with the any-width bit,
  as mac80211 `ieee80211_determine_ap_chan` reads it;
- the NVM describes the secondary channel, neither channel is 14, both are
  in one band, and the current MCC profile (or, without LAR, the NVM) marks
  both subchannels `NVM_CHANNEL_VALID | NVM_CHANNEL_40MHZ` (Linux v7.2
  `iwl-nvm-parse.c`; 22000 `ht40_bands` cover 2.4 and 5GHz);
- the current host policy permits the whole 40MHz span
  (`Owner::restrict_offer`, called before the power loader). Otherwise the
  bit is dropped and the offer stays 20MHz, like mac80211
  `ieee80211_chandef_downgrade`.

**Regulatory span.** `mvm_power::span_power` takes the lower of both
subchannels' host power and of the rules overlapping the 40MHz interval.
Each such rule must allow 40MHz and initiation, and one rule must cover
the whole interval: the conservative single-rule form of cfg80211
`reg_does_bw_fit`. The retained power owner (`Prepared`) and its
publication `Fence` keep the span. Every ceiling, applied-power and
per-poll publication check therefore covers both subchannels, and
`current_power` additionally requires the firmware 40MHz flag on both.
The shared crate's `reg` module gives only `max_bandwidth_mhz` per rule;
no shared width helper was needed.

**Effects of a granted bit.**

- The PHY context is prepared at 40MHz before authentication, as mac80211
  creates the chanctx from the BSS chandef. Linux v7.2
  `mvm/phy-ctxt.c::iwl_mvm_phy_ctxt_cmd_data` writes the control channel,
  `IWL_PHY_CHANNEL_MODE40` and `iwl_mvm_get_ctrl_pos`: 0 for a control
  channel below the center, `IWL_PHY_CTRL_POS_ABOVE` (4) above it. Both
  the v1 channel-info layout (bytes 16..20) and the ultra-channel layout
  (bytes 16..24) are encoded. Removal repeats the same channel info.
- Before the PHY command, both subchannels must pass the receive policy
  and the firmware channel profile.
- The local HT profile advertises 20/40MHz and SGI40, from
  `iwl_init_ht_hw_capab` for an `ht40_bands` band. The shared JoinPlan
  `LocalPhy::ht40` negotiation selects 40MHz.
- `confirm` requires the response to select exactly the prepared 40MHz
  span. A response that narrows to 20MHz fails closed; it cannot leave a
  40MHz context under a 20MHz station.
- ADD_STA sets `STA_FLG_FAT_EN_40MHZ` (bit 26), from Linux v7.2
  `mvm/sta.c::iwl_mvm_sta_send_to_fw`.
- TLC sets `max_ch_width` = `IWL_TLC_MNG_CH_WIDTH_40MHZ` (byte 4), from
  `rs_fw_bw_from_sta_bw`. It also adds the 40MHz SGI bit (bit 1) when the
  peer advertises SGI40, from `rs_fw_sgi_cw_support`.
- Received HT rates may carry `RATE_MCS_CHAN_WIDTH_40` (bits 11..13).
  SGI is then accepted only under the SGI40 promise.
- The retained beacon must keep the same HT Operation (secondary
  included), the peer's 20/40 bit and, when used, SGI40.

`drivers/wireless/iwlwifi/gen2/ht40` smokes cover:

- PHY width/control-position encoding in both layouts, and refusal of a
  non-adjacent secondary;
- a complete Open join with the 40MHz PHY (width 1, position 0), FAT_EN_40,
  TLC 40MHz with SGI 20+40, DORA over 40MHz receive rates, an ordered
  close whose PHY removal keeps the 40MHz info, and no retained resources;
- the tag2 and `QOS_TIDS` programs toward the same 40MHz BSS staying at
  20MHz everywhere;
- refusal under a 20MHz-only policy, without NVM 40MHz flags, and toward a
  20MHz BSS;
- fail-closed refusal of a narrowing association response.

Measured programs and air validation remain external inputs.

### 3.37 Tag5 NSS2

Row nss2. Tag5 bit `NSS2` = bit 6 (§3.31) selects two spatial streams.
A signed program for exactly that bit set must be selected first; it
combines with the other bits (for example `HT40|NSS2`).

**Availability** (`nss2_available`). The bit is offered only for a
selected WMM/HT offer when:

- the NVM gives two TX and two RX streams (no MIMO-disable SKU) and two
  valid TX and RX chains;
- the AP's HT Capabilities receive MCS 8..15 (`rx_mask[1]`);
- the AP is not in static SM power save, which Linux v7.2
  `mvm/sta.c::iwl_mvm_sta_send_to_fw` maps to SISO.

**Effects of a granted bit.**

- The local HT profile advertises and selects MCS 0..15 in both
  directions (`iwl_init_ht_hw_capab` `rx_mask[1] = 0xff` with two RX
  chains). SM power save stays disabled.
- `confirm` keeps the negotiated MCS 8..15 toward the peer, or none
  toward a static-SMPS peer.
- ADD_STA sets `STA_FLG_MIMO_EN_MIMO2` (bit 28) when two streams were
  negotiated. Dynamic SMPS keeps `STA_FLG_RTS_MIMO_PROT` as before.
- TLC writes `ht_rates[IWL_TLC_NSS_2][IWL_TLC_MCS_PER_BW_80]` from
  Linux v7.2 `mvm/rs-fw.c::rs_fw_set_supp_rates`, at offset 16 (v2/v3,
  two per-width entries) or 18 (v4, three entries). The chain mask is
  every valid TX antenna (`rs_fw_set_active_chains`).
- Received HT rates may carry `RATE_MCS_NSS_MSK_V2` (bit 4) only under
  the local MCS 8..15 promise.
- The retained beacon must still offer MCS 8..15 and a non-static SM
  power save.

`drivers/wireless/iwlwifi/gen2/nss2` smokes cover:

- complete joins toward a two-stream AP with TLC v3 and v4: MIMO2, chain
  mask 3, NSS2 map 0xff, DORA over MCS15 receive rates, an ordered close
  and no retained resources;
- the tag2 program toward the same AP staying SISO;
- refusal toward a single-stream AP and toward a static-SMPS AP.

The `gen2/ht40` combined smoke covers `HT40|NSS2`. Measured programs and
air validation remain external inputs.

### 3.38 Tag5 Gen2 VHT at 80MHz

Row gen2_vht. Tag5 bit `VHT` = bit 7 (§3.31) selects VHT MCS 0..9 on an
80MHz 5GHz channel. The shared negotiation (`LocalPhy::vht80`) builds VHT
on the HT 20/40 profile, so a VHT program must also name `HT40`.
`validate_record` refuses `VHT` without `HT40`, and `feature_offers`
never lists such a set.

**Availability** (`vht80_center`). The bit is offered only when all of
these hold:

- `HT40` is available, on a 5GHz primary;
- the NVM reports VHT (`NVM_SKU_CAP_11AC`);
- the AP sends VHT Capabilities and a VHT Operation of width 1 with CCFS0
  an 80MHz center (42/58/106/122/138/155) and no second segment, the
  form mac80211 `ieee80211_chandef_vht_oper` reads as 80MHz;
- the 80MHz block contains both the primary and the HT secondary;
- the firmware profile marks all four subchannels VALID |
  `NVM_CHANNEL_80MHZ` (bit 10);
- `restrict_offer` finds the 80MHz span permitted by host policy.
  Otherwise VHT is dropped and HT40 remains; losing HT40 drops VHT too.

**Span generalisation.** §3.36's secondary channel is a `Span`
(center, width code 1 = 40MHz or 2 = 80MHz).

- `span_power` and `current_power` check every subchannel, the
  `NVM_CHANNEL_40MHZ`/`80MHZ` flag on each, and a covering rule allowing
  the span's bandwidth.
- `Span::control_position` is Linux v7.2 `iwl_mvm_get_ctrl_pos` in full:
  primaries 36/40/44/48 of center 42 give 1/0/4/5.

**Effects of a granted bit.**

- The PHY context uses `IWL_PHY_CHANNEL_MODE80` with that control
  position.
- Locally, VHT advertises SGI80, RX LDPC, one RX STBC stream and MCS 0..9
  on one stream, or two with `NSS2` (`iwl_init_vht_hw_capab`). TX
  LDPC/STBC follow their own bits.
- `confirm` requires the response to select exactly the prepared 80MHz
  span with VHT. It keeps the negotiated VHT TX map, limited to one
  stream for a static-SMPS peer.
- ADD_STA follows `iwl_mvm_sta_send_to_fw` exactly. Its `BW_80` case ORs
  `STA_FLG_FAT_EN_80MHZ` and falls through to `FAT_EN_40MHZ`, giving
  field value 3.
- TLC uses `max_ch_width` 80MHz, `IWL_TLC_MNG_MODE_VHT` and SGI bit 2.
  Per stream, `rs_fw_vht_set_enabled_rates` writes `BIT(highest + 1) - 1`
  into `ht_rates[nss][BW80]` (offsets 12 and 16/18).
- Received VHT rates are accepted up to 80MHz, MCS 0..9, with NSS2 only
  under the local promise.
- The retained beacon must keep the VHT Operation and a VHT RX map
  covering the TX map.

**Fixture.** The Gen2 interface fixture takes an operating channel
for scan, request, PHY check and the MPDU descriptor channel. It also
takes a VHT NVM profile (SKU 11N|11AC; channels 36..48 at 20/40/80MHz).
The 5GHz `FakeAp` uses its OFDM 6/12/24 rates.

`drivers/wireless/iwlwifi/gen2/vht` smokes cover:

- a complete 5GHz join on channel 36: PHY width 2/position 1, FAT field
  3, TLC 80MHz/VHT/SGI 20+40+80/MCS 0..9, DORA over VHT MCS9 80MHz
  receive rates, an ordered close whose PHY removal keeps the 80MHz
  info, and no retained resources;
- HT40-only and tag2 programs toward the same BSS staying HT at 40 and
  20MHz;
- refusal under a 40MHz policy, toward a 20/40MHz VHT BSS, and for a VHT
  program without HT40.

The `gen2/ht40` PHY smoke covers the 80MHz control positions. Measured
programs and air validation remain external inputs.

### 3.39 Tag5 Gen2 contiguous 160MHz

Row width_160, Gen2 part. Tag5 bit `WIDTH_160` = bit 8 (§3.31) widens a
VHT program to a contiguous 160MHz channel. A `WIDTH_160` program must
also name `VHT` and `HT40`: `validate_record` refuses it otherwise and
`feature_offers` never lists it.

**Availability** (`vht160_center`). The bit is offered only when all of
these hold:

- VHT80 is available (§3.38);
- the AP advertises 160MHz support (VHT Supported Channel Width Set 1 or
  2);
- the AP's VHT Operation has width 1, CCFS0 the selected 80MHz center
  and CCFS1 a 160MHz center (50/114/163) eight channels away, the
  contiguous 160MHz form of mac80211 `ieee80211_chandef_vht_oper`;
- all eight subchannels are VALID | `NVM_CHANNEL_160MHZ` (bit 11). Linux
  v7.2 `iwl-nvm-parse.c` sets `vht160_supported` from that flag;
- `restrict_offer` finds the 160MHz span permitted.

80+80 (`discontiguous()`) is refused. A 160MHz BSS still offers VHT80
on its primary 80MHz block.

**Effects of a granted bit.**

- `Span` width 3 covers eight subchannels. The PHY context uses
  `IWL_PHY_CHANNEL_MODE160` with `iwl_mvm_get_ctrl_pos`; primary 36 of
  center 50 gives position 3.
- Locally, VHT adds `SUPP_CHAN_WIDTH_160MHZ` | `SHORT_GI_160`
  (`iwl_init_vht_hw_capab`), and the shared `LocalPhy::vht160`
  negotiation selects 160MHz.
- `confirm` requires exactly the prepared contiguous 160MHz span.
- ADD_STA keeps the FAT field 3 that `iwl_mvm_sta_send_to_fw` produces
  for `BW_160`.
- TLC uses `max_ch_width` `IWL_TLC_MNG_CH_WIDTH_160MHZ` (3) and SGI bit
  3. Per stream, it copies the 80MHz map into `IWL_TLC_MCS_PER_BW_160`
  (offset +2), as `rs_fw_vht_set_enabled_rates` does when
  `ieee80211_get_vht_max_nss` allows the stream at 160MHz. Without
  Extended NSS BW that is every negotiated stream.
- Received VHT rates may carry `RATE_MCS_CHAN_WIDTH_160` with SGI under
  the SGI160 promise.
- The retained beacon must keep the VHT Operation, 160MHz support and,
  when used, SGI160.

`drivers/wireless/iwlwifi/gen2/vht` smokes cover:

- a complete join on the fixture's 160MHz profile (NVM channels 36..64
  with 160MHz flags; a 5170..5330MHz policy rule allowing 160MHz): PHY
  width 3/position 3, TLC width 3, SGI 15, BW80 and BW160 maps 0x3ff,
  DORA over VHT MCS9 160MHz receive rates, an ordered close keeping the
  160MHz removal info, and no retained resources;
- a VHT80 program toward that BSS using its primary 80MHz;
- refusal under an 80MHz policy and toward an 80MHz BSS.

The fixture policy has no DFS flag on channels 52..64, so it does not
show DFS behaviour. Measured programs and air validation remain external
inputs. Gen3/Sc 160MHz is §3.62.

### 3.40 Qualified Gen2 active probes before association

`Owner::scan_power_request(channels)` requests the signed 64-byte NIPW
tag6 program. It binds the retained exact MAC, API77 executable, native PCI
power facts, NVM chain masks and SMBIOS platform identity using the same
identity inputs as station power (§3.11), then hashes the exact ordered
channel list with a separate active-scan domain. The canonical name is
`iwlwifi/mvm-api77-active-scan-power-v6-<binding-sha256>.bin`. Record bytes
46..48 are `[6,0]`, bytes 62..64 are zero; SAR, measured maximum conducted
power and antenna-gain bounds retain the ordinary NIPW interpretation.
Station tags1..5 cannot authorize this firmware emitter. Each requested
channel set requires its own qualification; identification alone grants no
permission. The program covers the source's legacy 2.4/5GHz probe rates,
up to20 SSIDs and 30TU active dwell, without adding HT/VHT capabilities.
The retained native binding exposes this metadata to deployment tooling as
`iwlwifi::gen2_scan_transmit_power_request(channels)`; it returns no RF grant.

`mvm_device::Device::scan` accepts `ScanRequest::active` for an idle
`Configured` Gen2 owner. It loads that exact signed scan program and uses
the existing retained control worker; dropping a public waiter does not
cancel the device operation. Random-address, six-GHz, caller probe IEs and
custom dwell remain refused by this profile. The usual receive-policy
coverage and current NVM channel list apply to every requested channel.
After a fresh MCC query, a probe bit is enabled only for firmware
VALID|ACTIVE|20MHZ channels (and IBSS without LAR), with neither firmware
radar nor host DFS/NO_IR. Other channels stay passive in the same request.
Channel14 stays passive because the common 2.4GHz probe segment carries
OFDM rates. A request with no admissible probe channel is refused before
emitting commands.

From `Configured`, the owner installs the native v5 `REDUCE_TX_POWER`
SET_CHAINS SAR table, then SET_DEVICE (mode1) with the minimum of the
measured maximum and every active channel's current host EIRP minus the
qualified antenna gain, in eighth-dBm. Both correlated empty native
receipts precede `SCAN_REQ_UMAC`; SET_LINK cannot protect a scan engine
with no station link, PHY, peer or data queue. The ordinary v14..17
`SCAN_PROBE_PARAMS_API_S_VER_4` builder emits the native MAC/SSID/rate
segments. Directed and wildcard scan slots use the common terminal
notification parser and cannot be reused until slot0 completes. The global
device limit remains restrictive after completion; finishing a scan never
sends a permissive power reset or opens carrier.

Every asynchronous preparation, power command, scan publication and result
wait is polled inside current scan-qualification capability invocation and
a fresh host-policy check. Policy tightening below the acknowledged device
ceiling or source revocation prevents further commands and result
publication. A post-attempt failure closes the owner and executes the
existing suspend transport's DMA-stop/software-reset path to stop the
autonomous radio. Failed or ambiguous stop retains allocations; recovery
must rebuild the owner. Pre-attempt missing/invalid qualification or policy
leaves `Configured` retryable.

The native `drivers/wireless/iwlwifi/gen2/active_scan` regressions exercise
literal TFH/RFH probe template and power bytes, no premature peer/PHY,
repeated completed slot reuse, missing/revoked input and NO_IR/DFS refusal,
and power/source tightening while the SAR, device-limit or scan receipt is
held. These tests cover software contracts; real firmware, signed deployment
measurements and RF operation still require physical acceptance.
Dropping the public scan waiter retains the worker and exact hardware
operation. If its outer executable/PCI/receive-policy fence closes before
the active-scan future can observe the loss, the retained worker detects
the still-Scanning owner and executes the same stop/reset repair. A native
regression holds the scan receipt, drops the public waiter, revokes the
inner scan authority or outer policy, and checks terminal closure without
publishing another scan or discarding the ambiguous command allocation.

### 3.41 Alternate native Gen2 BAID allocation ABI

An API77 image with `IWL_UCODE_TLV_CAPA_BAID_ML_SUPPORT` (63) uses
`DATA_PATH_GROUP / RX_BAID_ALLOCATION_CONFIG_CMD` (5/0x16), matching
Linux `mvm/sta.c::iwl_mvm_fw_baid_op_cmd`. Without that capability it keeps
ADD_STA48. The CONFIG layout accepts source versions1 and2; an absent or
UNKNOWN version uses the upstream v1 default. Other versions leave BA
unsupported and cannot fall through to ADD_STA. The capability selects a
control ABI for the existing single-link station; it grants no MLO role,
additional hardware radio or RF authority.

Both versions send16 bytes: ADD action0, the exact retained AP-station0
mask1, TID0..7, starting sequence and negotiated receive window (at most32).
The correlated four-byte response is a signed BAID value, distinct from
ADD_STA's status/BAID-valid bitfield. Negative allocation replies decline
ADDBA; IDs outside0..31, duplicates or malformed extents close the native
owner. A successful allocation still cannot activate host admission until
the matching ADDBA Response has completed on the actual management queue.
The existing exact executable-bound signed BA program is required; the
firmware capability alone never selects it.

REMOVE action2 names the allocated BAID for v1, and the exact station0
mask/TID for v2. A terminal correlated four-byte removal receipt precedes
the existing `sync_ba_rx` DEL_BA marker. Host windows, partial nested
bundles and queued frames close before the removal await; the BAID is not
released/reused until that exact marker arrives. Receive descriptors,
TID/BAID checks, SN wrap handling, CCMP replay and native TX completion
remain owned by the same retained state as the ADD_STA profile.

Native `drivers/wireless/iwlwifi/gen2/ba` regressions compare both wire
layouts with fixed literals and exercise Open/WPA2 allocation, an out-of-
order hole across SN4095, ordered PN release, native remove plus exact RX
marker, stale-BAID drop and a fresh agreement. Unknown versions refuse
both allocators; a malformed allocation reply closes carrier while the
original native queues remain retained. Physical firmware/RF acceptance
remains separate from these software models.

### 3.42 Native FIFO geometry and TLC feedback prerequisites

`iwlwifi::gen2_shared_memory_configuration()` performs one retained,
read-only query against an idle `Configured` owner. It follows
`fw/smem.c::iwl_get_shared_mem_conf`: SYSTEM_GROUP2/command0 with
`EXTEND_SHARED_MEM_CFG` (capability80), otherwise legacy0/0x25, with no
request payload. The current executable/PCI scopes enclose the complete
native command transaction; no regulatory or measured RF input is required
to read geometry. A public waiter can be dropped while the retained worker
and command/DMA owner finish the exact reply.

The bounded 22000 response parser reads the36-byte prefix, LMAC count1..2,
and the actual15 FIFO sizes in each72-byte LMAC record. At least the two-
slot extent is required, as upstream does; v4 additionally requires the full
260-byte layout. Unknown future versions, malformed extents and other LMAC
counts fail the owner and preserve native resources. Internal firmware
addresses remain opaque and are never interpreted as CPU/DMA pointers.
`Gen2SharedMemory::{lmac_count,tx_fifo_bytes,edca_payload_ceiling}` returns
owned metadata. The last method uses the source Gen2 EDCA mapping
BK1/BE2/VI3/VO4 and checked subtraction of Linux's256-byte command/header
and next-packet margin. Out-of-map TIDs/FIFOs/LMACs and an undersized FIFO
return no ceiling. The complete reply is retained in the current boot's
power context and is discarded when that context is rebuilt after recovery.
These facts grant no channel, power, queue, key or controlled-port authority.

The ordinary retained RX service consumes the20-byte native
`TLC_MNG_UPDATE_NTFY_API_S_VER_3` (DATA_PATH5/0xf7). Matching station0
A-MSDU updates retain an eight-TID bitmap and firmware size; a size below
2000 disables all TIDs, matching `mvm/rs-fw.c`. A retained3839-byte ceiling
prevents inference of an unnegotiated larger peer profile. Foreign stations
and RATE-only updates cannot change the limits; malformed matching input
clears stale aggregate permission. The context belongs to one prepared
association, and queued earlier TLC updates are retired before the new TLC
configuration is published. Feedback is consumed separately from MPDUs and
can never become an Ethernet packet or open carrier.

`drivers/wireless/iwlwifi/gen2/smem` and `.../tx_amsdu` include
fixed geometry/TLC boundary tests plus native TFH/RFH query, late-reply and
feedback-consumption cases.
The separately qualified sender consuming these facts is defined in §3.43.

### 3.43 Bounded native Gen2 TX A-MSDU

The generic tag5 emitting program adds `TX_AMSDU` (bit512). The exact
feature bitmap participates in the signed program identity; an older
station program cannot authorize aggregation. The selected AP must offer
WMM and HT, and the current prepared association, measured power source,
regulatory/PCI/executable scopes and controlled port remain required.
Gen3/Sc remains outside this sender.

Before preparing data for that program, the owner obtains the native FIFO
geometry in §3.42. The TLC configuration explicitly enables A-MSDU on
v2/v3 and sets `max_mpdu_len`3839 on all admitted versions. No aggregate is
published until current station0 TLC feedback enables its TID. The bound
is the minimum of the firmware size, actual EDCA FIFO minus256 bytes and
3839 minus46 bytes for QoS MAC, CCMP and FCS overhead. CDB firmware uses
LMAC1 above channel14; other profiles use LMAC0. Geometry belongs to the
current boot, while TLC feedback belongs to the current association.

The retained device worker collects up to eight same-TID frames. It greedily
packs at least two admissible Ethernet frames into complete RFC1042
subframes, preserving order and required inter-subframe padding. The
encoder rejects control/tunnel frames and mismatched source addresses.
Packets requesting checksum assistance, and packets that do not fit the
live limits, use the existing single-MSDU path without losing the remaining
batch. A QoS aggregate uses the actual TID queue, A3=BSSID, the QoS
A-MSDU-present bit and native `TX_CMD_OFFLD_AMSDU`; one MPDU consumes one
sequence number and one native completion. Firmware applies CCMP and its
single PN to the whole plaintext aggregate. Host key material and host PN
allocation are not introduced.

A-MSDU and native `TX_CMD_OFFLD_PAD` are mutually exclusive. Linux
`mvm/tx.c`, `mld/tx.c` and
`pcie/gen1_2/tx-gen2.c::iwl_txq_gen2_build_tfd` leave the A-MSDU QoS
header immediately adjacent to its first subframe; ordinary QoS frames
retain their two-byte transport pad. The native descriptors use
TB lengths20/30/payload for pre-AX210 and20/38/payload for AX210+, with
no extra two-byte gap or PAD flag. An independent literal TFH/flags
regression and the Open/WPA2 conversations check these descriptors and
ordinary QoS padding.

The same current-policy and measured-power checks enclose publication,
every pending native receipt poll and terminal completion. An ambiguous
receipt or authority loss closes the data owner and retains the native
frame/DMA allocation. Dropping a public sender waiter leaves the retained
device worker responsible for the batch, as for ordinary data.

The `drivers/wireless/iwlwifi/gen2/tx_amsdu` native conversations
cover Open and WPA2 subframes in one MPDU, exact command/header/padding
bytes, current TLC and signed-program refusal, same-TID queue routing,
single-MSDU fallback and late-receipt power revocation with DMA retained.
Physical acceptance remains pending.

### 3.44 Separately qualified native Gen2 HE station

Generic tag5 bit1024 selects the native HE emitting program. The NVM
response must set `NVM_MAC_SKU_FLAGS_802_11AX_ENABLED` (bit4); the retained
firmware must explicitly describe an admitted `STA_HE_CTXT_CMD` version,
alongside the existing ADD_STA12/TX9/RX4/rates2/firmware-TLC contract. A PCI
name, a peer HE element or an older HT/VHT measured program cannot supply
these facts. Sc HE is §3.49 and API89/Bz HE §§3.57–3.58.

With LAR enabled, the current MCC reply must also carry an HE-capable
profile: v4 bit10 or v8 bit13 can prohibit11ax globally, independently of
individual channel flags. A legacy v3 reply cannot authorize HE. A queued
CHUB profile change closes HE admission until a fresh MCC transaction;
every existing current-power check enforces this prohibition.

`LocalPhy::with_he` binds the local implementation facts to the actual
beacon and Association Response. The bounded local HE profile advertises
MCS0..7 on one stream, or two with the separately granted NSS2 bit, at the
already qualified HT/VHT width. It promises HE-variant HT Control,
32-bit BA bitmap reception, hardware RX LDPC/STBC below80MHz, and the
source-backed SU/MU guard-interval/receive formats; it promises no TWT,
dynamic fragmentation, beamforming or multi-TID TX aggregation. HE in5GHz
requires the VHT program;160MHz requires its existing signed width bit.
The HE response must preserve the prepared width and a usable local/peer
MCS intersection. The current beacon must preserve the response-bound HE
capability/operation and optional MU EDCA/UORA parameters.

Before data publication, MAC_CONFIG enables station HE and marks the NIC
not ACK-enabled. LINK_CONFIG publishes HE timing, color, RTS threshold,
UORA and MU EDCA fields under the native modify/flag masks. The legacy
ADD_STA companion uses `STA_HE_CTXT_CMD` versions1/2/3 with exact80/88/92-
byte layouts. Firmware API52 controls the source's v2 opt-in; unknown
future versions are refused. Packet-extension thresholds translate the
peer's checked PPE bitstream into the firmware's NSS/bandwidth PPET8/PPET16
table, including cross-byte fields, or use its nominal padding when PPE is
absent. Missing HE RU entries retain7 (none); HE does not apply EHT's
threshold inheritance. MU EDCA AC records map into BK/BE/VI/VO firmware
order, and malformed/duplicate optional elements fail association.

Native empty receipts for MAC, link and HE context precede TLC/data setup.
TLC uses HE mode3, the response-intersected per-stream MCS maps and the
qualified maximum width; static SMPS constrains TX to one stream. HT/VHT
fallback maps and the existing coding bits remain separately bounded.
Original rates-v2 HE RX descriptors must fit the local NSS/MCS/width,
coding and SU/ER-SU/MU guard-interval promises; trigger-only or unadvertised
coding shapes stay closed.

A received +HTC QoS DATA frame requires the negotiated HE control variant
and a complete four-byte control field. Its original Order/EOSP/header
bytes remain intact. The native data parser, firmware-CCMP IV/body offsets,
complete deaggregation and BA bundle capture account for the30-byte header
before any sequence/PN publication. A malformed control field cannot
consume replay ownership. Firmware continues to own key material,
authentication and TX PN; no host crypto or autonomous control-plane
authority is introduced.

The `drivers/wireless/iwlwifi/gen2/he` tests include independent
v1/v2/v3 context literals, PPE cross-byte decoding and MU EDCA/UORA
boundaries; actual Open/WPA2 HE MAC/link/TLC conversations and +HTC replay;
NVM/program/response refusal; and a dropped public waiter with source
revocation while the native HE context receipt is held. The retained worker
closes carrier and pins ambiguous command DMA. The tests include the global
MCC prohibition checks. Physical acceptance remains pending.

The public capability-reporting continuation is §3.45.

### 3.45 Gen2 negotiated security and capability metadata

`Device::associate` retains the shared `JoinPlan`'s actual AKM and PMF
result for both PSK and SAE credentials. The native WPA2 plan offers PMF
Optional to an MFPC AP when the native key/RX-sync contract is available;
it accepts an AP requiring PMF and advertises MFPC in its own RSNE.
A non-MFPC AP retains the existing non-PMF WPA2 profile. Shared admission
continues to reject incompatible ciphers and group-management ciphers.
PSK-SHA256 is preferred over ordinary PSK when offered, following the
shared owner. A PSK credential cannot consume an SAE association or its
PMK, and the SAE owner cannot consume a PSK association.

The retained four-way session selects the negotiated suite:

| AKM | Native supported profile | Descriptor version | PTK derivation | MIC |
| --- | --- | --- | --- | --- |
|2|PSK/CCMP-128, with or without PMF|2|HMAC-SHA1 PRF|HMAC-SHA1-128|
|6|PSK-SHA256/CCMP-128, with or without PMF|3|SHA256 KDF|AES-CMAC-128|
|8|SAE group19/CCMP-128 with PMF|0|SHA256 KDF|AES-CMAC-128|
|24|SAE-EXT-KEY H2E group19/CCMP-128 with PMF|0|SHA256 KDF|HMAC-SHA256-128|

AKM24 follows the bounded shared group19 implementation:32-byte PMK,
16-byte KCK/KEK/TK/MIC, and the AKM Suite Selector element participates in
the SAE H2E commit/confirm exchange. Hunt-and-Peck cannot select AKM24.
The selected station RSNE, including SAE's PMKID, is echoed unchanged in
M2. No other SAE group, wider PMK or management cipher is inferred.

The RSNXE continuation binds the retained native `JoinPlan`'s actual
station RSNXE to M2 under the selected suite MIC, and checks the retained
beacon AP RSNXE as an exact singleton in authenticated/decrypted M3.
Missing, changed or duplicated AP RSNXE fails before advancing EAPOL
replay or installing keys; a PTK rekey retains the same transcript.
Native Gen2 H2E AP fixtures check the association/M2 match and construct
independently authenticated M3 variants for AKMs8/24. The Sc transcript has
its independent command/key-owner evidence in §3.48.

PMF follows the negotiated RSNE independently of the AKM, matching Linux
`mvm/sta.c::iwl_mvm_set_sta_key`'s `sta->mfp` and
`iwl_mvm_send_sta_key`'s `STA_KEY_MFP`. Every initial PMF M3 must carry an
authenticated IGTK KDE. The same native PTK/GTK/IGTK commands, exact RX
marker, continuing power/policy checks and disabled-peer state from §3.33
precede opening the controlled port. A missing IGTK or invalid suite MIC
installs no key. PTK-rekey candidates retain the negotiated PMF state;
existing retransmission, same-material rejection, radio-lifetime replay
history and PN-restore rules remain in force. PMF robust management RX and
ordered key/IGTK retirement are shared across all four AKMs.

`get_wireless_info().hw_caps` reports HE only when the actual NVM HE
SKU and implemented native HE-context/HT/TLC command contract agree, and
VHT when the NVM VHT SKU and native HT/TLC contract agree. These metadata
facts do not depend on a transient MCC response or infer a measured
emitting program. `phy_capabilities(5000)` supplies the implemented
SISO VHT80 capability plus HT40 intersection;2.4GHz remains HT-only and
6GHz remains absent. Metadata queries submit no command and never open
carrier. Current NVM/MCC, AP response, exact signed program and live power
checks still govern each association and emission.

The `drivers/wireless/iwlwifi/gen2/pmf` conversations cover native PSK2
and PSK-SHA2566 PMF, exact station RSNE/M2, suite-specific MICs, mandatory
IGTK, native key flags/IGTK/RX-marker order, BIP replay and fresh
deauthentication; SAE24 H2E suite-bound confirm and HMAC-SHA256 with
negative SAE8 MIC and Hunt-and-Peck cases; and held IGTK receipts with
authority loss before port publication. The HE subgroup adds SKU/ABI and
band-specific capability metadata checks without radio activity. Sc's independent
WPA2-PMF/SAE-EXT-KEY and HE evidence is recorded in §§3.48–3.49; no
parked chip profile is enabled by another transport's results.

### 3.46 Gen3/Sc retained current regulatory authority

The native MLD `Device` uses the authenticated shared regulatory DB as its
current policy source. Private RAM fixtures install an explicit isolated
`Database` through the same snapshot and fence interfaces. The requested
country/rules must equal the installed policy before native association
starts. Every native command publication, pending command/management/data
poll and TX publication invokes a retained transaction bound to that exact
immutable DB installation. Replacing or clearing it while configuration is
pending closes the operation. There is no stale caller-domain fallback.

The retained `Connection` records the actual MCC v8 applied country,
permission vector and ETSI5GHz geographic WMM flag, primary/width/center
span, programmed global power ceiling and configured EDCA facts. As Linux
allows, the firmware's applied country may differ from the request; the
actual map is still intersected with host rules. Native ETSI WMM and all
overlapping host WMM floors raise CWmin/CWmax/AIFSN and cap TXOP in32us
units, before both initial and response-refined native link programming. After terminal association receipts, the device replaces the
transaction with a live station fence. A same-country replacement that
still permits the entire span, programmed power and EDCA remains valid;
a country change requires a fresh MCC transaction, and a tightening or
missing policy closes admission. The world country `00` is admitted under
its actual rules, as in Linux; it is not an unrestricted policy.

The source/MCC-policy proof also encloses RFH processing, pending EAPOL and
BA maintenance, queued TX and copied Ethernet/IPC/stack delivery. A native
`MCC_CHUB_UPDATE_CMD` invalidates the shared native epoch before another
publication; copied deliveries retain that same epoch. Native Activity
waits (`Hardware::activity() -> runtime::Activity`, still a
`Future<Output = ()>`) retain the current source/RF proof and recheck it on
every future poll, so policy loss exits an IRQ/timer wait immediately and
reaches the same error/stop owner. Hardware poll errors close the receive
epoch and no queued packet can acquire the next owner.

A failure or public-future cancellation leaves the native owner marked for
repair. The retained device work slot closes carrier and host queues, then
runs `Hardware::stop_for_suspend`: interrupt masking, a bounded DMA-stop
attempt, software reset and PCI BME disable. The reset and BME-off attempts
still run when the engine acknowledgement is missing; Bz waits at least 10ms
after that stop attempt, as Linux does. A missing DMA acknowledgement or
BME-disable failure keeps the native allocations pinned and the transport
armed; reset/BME-off alone is not a claim that prior DMA has drained.
Stop/reset needs the PCI transport
owner, independently of continuing RF or firmware-source permission.
Ambiguous stop retains all allocations; only a later successful native
restart can replace them. The background pump and synchronous drain both
drive this retained work after the caller stops polling. Configuration
cannot resume on a cancelled or invalidated native epoch.

An operator/socket close retains a separate close request before waiting
for native state. Carrier and ordinary data close immediately. If a healthy
M4/key transaction completes after that request, its old publication is
rejected and the close owner performs ordered native retirement. The
background work slot also completes this close if its direct waiter is
dropped. Actual source/policy loss still uses transport-stop repair.
Completed close waiters cannot retire a later station, and a close arriving
during recovery remains pending before new association or scan admission.

The implementation has pure current-DB/span/country/power tests, fixed
MCC/geo/EDCA literals, actual RFH/TX/copy publication checks, Sc native
CHUB/held-M4 receipt conversations, and a dropped public passive scan with
a held native command. A dropped-close-waiter regression holds native M4
and proves the retained close still completes ordered station retirement.
Two additional stop regressions exercise missing engine acknowledgements
and BME failure:
actual capability-checked CSR reset writes, the BME-disable continuation,
quiescence-error return and unchanged native queue/DMA retention. Their
explicit RAM backend represents no physical DMA or RF acceptance.
Immutable MCC channels use `Arc<[u32]>` so copying a native proof does not
copy its channel vector. Optional BIOS SAR/geo/antenna table enforcement is
§3.47. No new chip-specific station ABI or physical
RF acceptance follows from the common policy and transport-stop tests.

### 3.47 Optional native MLD BIOS and AP power ownership

The MLD/Sc owner follows Linux `mld/regulatory.c` and
`fw/{acpi,uefi,regulatory}.c`. Its optional BIOS policy is separate from
the Gen2 signed emitting-program contract in §3.11. Missing, disabled or
unusable optional BIOS profiles do not create a new Sc SMBIOS or board
certificate requirement. The calibrated firmware/NVM restrictions and
current host/MCC admission remain in force; no host measurement is invented.

`mld_platform` obtains exact-endpoint WRDS/EWRD/WGDS/PPAG results through
`narf_power::pci_firmware::PciMetadata`. The shared owner invokes the
actual delegated platform Power grant and the current endpoint grant for
each typed query. Firmware methods may have side effects; the radio PCI
grant does not authorize arbitrary AML evaluation. The lookup uses actual
PCI topology, `_SEG`, `_BBN` and immediate `_ADR` children. An ancestor's
table is never substituted for a missing endpoint companion. Absent,
invalid, authority-denied, unavailable, ambiguous and firmware-error inputs
remain distinct owned facts. EWRD is retained for separate profile
selection; Linux's current MLD default selects WRDS profile1 for both chains.

Before association or an admitted active probe, the Hardware owner records
its input snapshot and programs applicable PPAG, SAR and geographic SAR in
Linux order. PPAG uses the actual optional DMI allowlist and source-specific
firmware BIOS-revision compatibility; neither is a radio admission grant.
The real command payloads are PPAG v7/v8, REDUCE_TX_POWER v10/v11 and
PER_CHAIN_LIMIT_OFFSET v5/v6. Each requires its correlated native empty
receipt before preparation completes. Disabled SAR sends no replacement
table. CDB remains zero in the single-radio native profile, matching
Linux's one-table fill. Cancellation or failure after publication retains
the in-progress native owner and requires a fresh transport generation;
another failed lookup cannot default-clear an already programmed limit.

`FirmwareApi::bios_commands` retains TLV73's four-byte command/source
revision records. Malformed or duplicate records, including duplicate
empty tables, fail parsing. `bios_revision` distinguishes ACPI and UEFI
revision support and uses Linux's caller-provided fallback when no matching
record exists. Table acquisition, including the UEFI variables and the
remaining BIOS commands, is §3.100.

The initial station scalar intersects current host/MCC power with the
applicable legacy AP Country/Power Constraint and Cisco DTPC bound, and
its receipt precedes active-link publication. Active probes use a
device-wide scalar before SCAN publication. Associated beacons can update
the AP bound through retained native work. Queued data waits for that
receipt, as do subsequent EAPOL and robust control transmissions. Missing
or invalid later AP data preserves the prior restriction. Every copied
station regulatory proof shares the programmed-power bound: an increase reserves
the possible higher value before command publication, and a decrease
becomes visible only after its native receipt and current-authority proof.

Ten native BIOS source/receipt/cancellation and complete Sc AP-power
conversations cover this owner. No additional chip-specific station ABI or
physical RF measurement follows from these tests.


### 3.48 Native Sc negotiated PMF and SAE-EXT-KEY

The Sc `Connection` admits WPA2 AKMs2/6 and SAE AKMs8/24 through the
shared `JoinPlan`, intersected with its actual NVM HT/VHT stream limits.
An MFPC peer enables optional WPA2 PMF, including an AP requiring PMF;
a non-MFPC peer keeps the existing non-PMF WPA2 offer. The exact negotiated
station RSNE and station RSNXE are sent in association and repeated in
EAPOL message2 under its MIC. The AP's singleton RSNXE is retained from
the checked beacon and must match authenticated message3 before keys or
EAPOL replay counters change; absence, changes and duplicates are refused. Pairwise
rekeys preserve these transcript facts. Optional response RSNEs cannot
change that AKM, cipher or PMF contract.
SAE always requires PMF and BIP-CMAC-128.

SAE uses the plan's actual PWE choice: H2E when advertised, otherwise
hunting-and-pecking. AKM24 binds the complete peer and station Commit
AKM Suite Selector elements; the AP Commit is never truncated to98bytes.
Anti-clogging retries reuse the same scalar/element and place their token
according to the PWE method. Native rate parsing admits membership selector123
only after the shared plan proves SAE-H2E; the selector is never a TLC rate. A verified Confirm produces both the PMK and
PMKID; association carries the PMKID and station RSNXE. AKM24's group19
four-way exchange uses the existing SHA256 KDF and HMAC-SHA256-128 MIC.
Existing SAE-PK AP fingerprint/KeyAuth verification still precedes PMK
adoption; ordinary SAE SSIDs/passwords retain their raw octets.

The peer's STA_CONFIG v2 MFP field and SEC_KEY_CMD v1 flags follow Linux
`mld/sta.c::iwl_mld_add_modify_sta_cmd` and
`mld/key.c::iwl_mld_get_key_flags`: PMF PTK0x22, receive-only GTK0x4a and
receive-only IGTK0x6a. IGTK indices4/5 use the authenticated KDE IPN in the
native RX-sequence field. An exact empty receipt and ordered native RX
marker precede host IGTK adoption and its replay-floor initialization.
Identical material at the same live index is never reinstalled or PN-reset.
Before any native key mutation, the Connection reserves SHA256 fingerprints
for new PTK/GTK/IGTK material in a16-entry owner-lifetime history. Previously
seen material cannot return after slot rotation or under a different key
role/index. Reuse or exhaustion closes the controlled port and fails the
owner; entries are never evicted to permit a counter reset. Thus the IGTK
sequence4/A→5/B→4/C→5/D→4/A is refused before the final REMOVE/ADD, even
after A left both host slots. The same reservation protects overwritten GTK
slots and fresh PTK replacement. The history contains no raw retired keys.
This is the Sc Connection/RSNA lifetime contract; Gen2's stronger radio
ledger across separate association owners, recovery and rebind (§3.30) is
not claimed for Sc. A fresh Sc RSNA establishes fresh authenticated nonces
and GTK/IGTK replay floors; no persistent-store authority is invented.
The native capture owner closes again before M4 and retains the existing
post-M4 RX marker before controlled-port publication. Packets copied while
M4 is held therefore cannot be delivered under the successor epoch or
consume its data PN.

PMF is enforced from negotiated admission. Unicast robust frames require
the MLD v3 CCM/MIC verdict, no firmware replay error, the exact bound AP,
a matching reported station when available and an advancing management
PN distinct from every data TID. A Protected bit alone is insufficient.
Broadcast robust frames retain host BIP-CMAC verification and the KDE IPN
floor. Authenticated SA Query requests receive native protected responses
with the same transaction ID. Outgoing robust station control frames use
the installed pairwise key through the native encryption flag. Linux
primary receive references are `mld/rx.c::iwl_mld_rx_crypto`,
`net/mac80211/rx.c::ieee80211_drop_unencrypted_mgmt` and
`net/mac80211/rx.c::ieee80211_process_sa_query_req`.

Seven full Sc native conversations exercise AKM2/6 PMF DHCP/IP and BIP
replay floors, AKM24 and legacy SAE modes, a wrong AP selector, actual
executable/PNVM/PCI revocation while an IGTK receipt is held, and held-M4
closed-copy admission. The PMF receive conversation also checks native
protected SA Query responses, bad-MIC, wrong-station and replay rejection.
The two rotation conversations send real authenticated/encrypted Group Key
messages through the retained native worker: IGTK4/A→5/B→4/C→5/D→4/A
with a same-live lower-IPN retry, and GTK1/A→2/B→1/C→2/D→1/A. Neither
retired-key attempt may publish a native key command or a group reply. No
firmware/radio hardware acceptance follows from RAM firmware fixtures.


### 3.49 Native Sc HE20/40/80 station ownership

Sc station configuration admits HE only from the actual NVM AX SKU and
supported native MAC_CONFIG v3, LINK_CONFIG v8, STA_CONFIG v2, PHY v6 and
TLC v6 contracts. It also requires a consistent firmware rate encoding:
Linux `mvm/ops.c` checks TX command, TLC update, RX MPDU and TX-response
versions together for rates-v2, and additionally RX-no-data for rates-v3.
Partial upgrades cannot advertise HE. The native TX body is limited to
v10/v11; rates-v3 moves the NSS bit from4 to5. Capability reporting is a
hardware/API fact and supplies no regulatory or emission authority.

The current MCC v8 HE prohibition clears HE in both active-probe templates
and station offers. Association intersects the shared HE plan with the
native HT/VHT selection and the full host/MCC spectral span. Only matching
20/40/80MHz spans enter the native HE owner. Unsupported optional HE can
use the existing legacy offer; a mandatory HE membership selector still
requires an admitted HE profile. The actual response must confirm HE and
its final native span. The shared response parser's SAE-H2E selector123
opt-in comes only from the already negotiated SAE join; it is a parsing
fact, never key, PHY, radio or controlled-port authority.

The bounded local source profile advertises one/two streams at MCS0..7,
RX LDPC/STBC, HTC_HE and supported GI/LTF combinations. It advertises no
TWT, fragmentation or beamforming. MAC v3 carries HE support and the
source-defined non-ACK-enabled aggregate interpretation. LINK v8 receives
HE operation, UORA, MU EDCA, RTS/TXOP and BSS-color facts; its removed
flags-mask field remains zero. STA v2 carries the native 2×5×2
packet-extension thresholds and HE control facts. TLC v6 uses mode3,
response-refined directional HE maps and zero unsupported160/320MHz slots.
Every command uses the existing retained native receipt/source/policy
owner before keys or controlled-port publication. A terminal receive or
reorder error, changed live HE/PHY operation, or beacon loss closes carrier
and receive publication and schedules the existing retained transport stop.
This stop attempts bounded DMA shutdown/reset/BME retirement without
requiring continuing emission authority and retains uncertain allocations;
merely reporting carrier down cannot leave an autonomous station live.

Receive admission reads the original v3 descriptor rate word before
reorder or replay mutation. HE rates require the response-bound HE owner,
its actual width, local RX NSS/MCS and advertised coding/GI capabilities.
Unsupported EHT/UHR formats cannot enter this HE owner. QoS Order requires
the negotiated HE-variant HT Control field and its original four bytes;
non-QoS Order and other control variants are refused. Header, CCMP IV,
deaggregation and replay offsets remain on the original MPDU. An invalid
rate/control copy therefore cannot consume the valid copy's packet number.
Live AP HE capability/operation/UORA/MU EDCA changes retain the existing
native stop/fresh-association rule, and MCC/source loss invalidates copied
station proofs before later RF publication or delivery.

Five native/kernel regressions are wired: complete versus partial rate
inventories; Open HE20/rates-v2, WPA2 HE40/NSS2/rates-v3 and SAE24-H2E
HE80/NSS2/rates-v3 through native contexts and actual kernel DHCP/IP;
original +HTC/rate/CCMP replay fences; MCC prohibition/missing HE response;
and a dropped public waiter with native STA receipt held while actual
executable, PNVM or installed policy is revoked, including retained stop
after changed live HE operation. These RAM transport tests do not supply
physical RF acceptance or admit another chip's station profile (§§3.57–3.58).
160MHz, 6GHz, EHT/320MHz and MLO are §§3.62–3.67.


### 3.50 MLD multiple RFH queues and immutable RSS ownership

The MLD station owner can configure fallback RFH0 plus two additional
physical RFH rings from supported RFH_QUEUE_CONFIG v1 and RSS_CONFIG v1
contracts. Queue0 retains native command, management, multicast and EAPOL
ownership. The native RFH payload names the actual retained coherent
status/free/used allocations and their initial posted prefix; every host
completion tag is reserved before command publication, since that payload
itself advertises the free index before its ACK. Additional queue IVARs
share the existing retained RX MSI-X slot/vector under the current PCI
invocation. The driver drains all owned rings and stamps each packet with
its physical ring identity and immutable copy-time receive epoch.

RSS uses a fresh 40-byte key from the existing guarded entropy provider,
the six Linux IP hash classes, and 128 indirection entries alternating the
additional queues. The key and table remain immutable for this transport
owner. An unavailable entropy provider or unsupported command inventory
keeps the fresh transport on its existing single queue; passive discovery
requires no new board qualification. Queues, key and command DMA remain
retained after publication or uncertain receipt. A fresh acknowledged
transport reset establishes the replacement owner. No throughput or
parallel CPU execution claim follows from sharing one retained worker.

Pairwise packet-number and A-MSDU continuation state are per physical
queue, matching `mld/rx.c::iwl_mld_check_pn`; RSS flow affinity keeps a
replayed authenticated flow in its queue. Each native BAID has a separate
host reorder window/NSSN on every queue, matching `mld/agg.c`. An ADDBA
response activates all reserved windows only after its actual TX receipt.
The native session inactivity bound reflects valid traffic on any of its
queues; reorder-hole timers remain per queue. Native DELBA removes the
firmware BAID once and requires a matching type/cookie/BAID marker on
every owned physical queue before any host window or BAID may be reused.
A command ACK, empty queue or one marker cannot supply that proof.

The same all-queue prefix rule fences key replacement, final controlled
port publication and reconnect generations. Copies made while capture is
closed cannot acquire the successor epoch or consume its PN. Pairwise key
changes reset every queue's pairwise state and discard all old reorder
copies; group/management replay remains on fallback0. A terminal error or
revoked executable/PNVM/PCI owner uses retained transport cleanup and
preserves uncertain allocations rather than treating a late ACK as proof.
Primary layouts and owners are Linux `fw/init.c::iwl_configure_rxq`,
`fw/api/rx.h::{iwl_rfh_queue_config,iwl_rss_config_cmd,iwl_rxq_sync_cmd}`,
`mld/fw.c::iwl_mld_send_rss_cfg_cmd` and
`mld/rx.c::iwl_mld_sync_rx_queues`.

Native regressions are wired for three actual RFH allocation/configuration
receipts, WPA2 DHCP over fallback0 and unicast IP copied from both extra
rings, per-queue PN/replay, misplaced EAPOL refusal, a held final queue
marker with closed-prefix copies, cancelled-join stop/retention and refusal
of late-marker resurrection, per-queue BA reorder/NSSN and all-marker BAID
reuse, and executable revocation while
the native configuration receipt is held. A literal wire test checks the
RFH/RSS layouts and correlated all-queue prefix. Gen2's distinct MVM
key/BA/PN continuation is §3.52. The API89 profile (§3.57) reuses this
complete physical-ring owner, with actual RFH1/absent-RSS and MVM sync1.


### 3.51 Sc native TX A-MSDU batching

The Sc station intersects its confirmed WMM/HT peer, admitted access
category and native TLC v2/v3/v4 station0 A-MSDU size/TID feedback before
batching. Feedback remains a scheduling/geometry fact; it supplies no key,
controlled-port, firmware, PCI or RF authority. Malformed matching feedback
suppresses batching, and a foreign station cannot replace local facts.
An actual firmware shared-memory receipt bounds every candidate further.
The retained firmware's capability40 selects the CDB LMAC by the current
2.4/5GHz band, and capability80 selects Linux's extended SYSTEM command
rather than the legacy bare opcode. FIFO addresses remain opaque. The
Bz EDCA FIFO order starts at BK0/BE1/VI2/VO3; negotiated HE selects the
corresponding trigger FIFO4–7. The sender keeps Linux's256-byte FIFO
margin and the existing3839-byte complete-MPDU bound. Unavailable or
unsupported geometry leaves the ordinary single-frame path available;
an uncertain native query retains its command/DMA owner and fails closed.

Two original IPC frames and their individual credit deadlines remain
owned until native publication succeeds. Busy credit preserves both;
an unsuitable pair uses singles without discarding the second packet or
renewing its deadline. Partial-checksum requests keep the existing
single-frame hardware offload. The structural A-MSDU encoder refuses
control/tunnel encapsulations and foreign source/multicast destinations.
The host builds bounded plaintext subframes and the original QoS header;
firmware keeps the installed CCMP key and assigns one PN to the complete
MPDU. Native AMSDU/PAD flags remain exclusive, with no QoS padding gap.
Every actual queue publication invokes the existing current source/PCI/
regulatory owner, and key/close epochs keep their existing all-ring fence.

Four native Sc tests are wired for Open/WPA2/HE, actual extended and
legacy SMEM selection, CDB/HE FIFO bounds, TLC/TID/partial-checksum
fallback, and two-frame retention under native credit exhaustion across
the physical TX ring wrap. Actual executable/PNVM revocation is exercised
with retained credit-blocked frames and a held native SMEM query; late
receipts cannot authorize publication and uncertain DMA stays pinned.
These are native QEMU software results; physical RF acceptance remains
separate. Gen2 retains its independently qualified sender in §3.43.

### 3.52 Gen2 physical RX queues and RSS continuation

The API77 Qu owner uses the existing context-v1 fallback queue0 and
retains two additional physical RFH rings under the actual firmware's
MULTI_QUEUE_RX_SUPPORT capability68. Linux sends fixed RFH/RSS structs
without version lookup: real Qu/QuZ/API77 omits both command entries;
Sc c103 reports RFH command2 and omits RSS. The native owner admits
these source-defined defaults and the fixed Sc2 payload alongside reported
v1. An explicit incompatible version keeps the single-queue path.
It obtains one fresh40-byte key from the existing secure RNG and keeps
that key and its immutable128-entry queue1/2 indirection for the native
transport lifetime. Unavailable entropy keeps single-queue discovery
available. Every ring is retained before
its configuration publishes the initial504 posted buffers, and its
actual receipt and RSS command precede station use. No device-reported
DMA address becomes a CPU pointer. The retained native RX interrupt
owner covers all rings using its existing live PCI capability.

The physical ring that copied a packet supplies its immutable queue
identity. Every queue owns its PTK replay and native A-MSDU continuation;
management, EAPOL and multicast remain on fallback0 and misplaced control
is refused before replay changes. A shared BAID agreement retains a
separate sequence window, NSSN/hole progression and partial original
bundle for each physical queue. Released copies retain their ring and
copy-time epoch. The existing512KiB station raw-copy budget spans all
queues. Retired PTK history records the maximum committed floor for each
TID across every queue, preserving it across later steering/reset changes.

MVM's native internal RX notification uses sync1; it is distinct from
MLD's sync0 profile in §3.50. Key/port and BAID retirement name every
owned ring in the command mask and require each exact type, cookie and
optional BAID marker. A sole marker, command ACK, duplicate or drained
host queue cannot prove another ring's prefix. A closed key/port epoch
refuses ordinary copies before replay; authenticated EAPOL stays on the
existing control owner. Only the complete native prefix permits current
source-fenced epoch commit. Dropping the public join waiter leaves the
MVM retained Work responsible for completion; source loss fails it closed
while native command/RFH/TX allocations remain pinned on uncertain proof.

Four native Qu public-interface cases carry actual capability68 and omit
the default command entries. They cover Open/WPA2 and actual kernel DHCP,
independent per-ring PN/sequence and misplaced-EAPOL checks, per-ring
BA/NSSN/nested-bundle ownership and held-marker BAID reuse, dropped
external join waiters with closed copies, and actual executable revocation
while the final ring marker is held. Sc's native positive and retained
source-loss cases additionally carry reported RFH2 with absent RSS;
a further native case checks incompatible explicit versions and malformed
actual RFH receipts without releasing published rings or reaching keys.
These ten MQ cases are native software/fixture results, without physical RF
or silicon acceptance. CPU/throughput scaling is separate; the retained
worker services these rings serially.
Primary contracts are Linux `fw/init.c::iwl_configure_rxq`,
`mvm/fw.c::iwl_send_rss_cfg_cmd`, `mvm/mac80211.c::__iwl_mvm_sync_rx_queues`,
and `mvm/rxmq.c::{iwl_mvm_check_pn,iwl_mvm_reorder,iwl_mvm_rx_queue_notif}`.

### 3.53 Native Sc periodic scheduled-scan continuation

The Sc station interface opts into terminal deferred START/STOP controls
under the actual delegated radio grant, exact source socket, administrative
UP, mode/owner generation and serialized native control lease. The retained
Device Work owns every native wait; dropping an external callback requests
cancellation and cannot drop command DMA or abandon autonomous firmware
emission. A completed START retains the source event authority and a private
nonwrapping host scan generation without retaining the command lease forever.
Ordinary scan/association refuse a live scheduled owner; disconnect/system
suspend retire it through the same native stop path.

The native profile follows Linux `mld/scan.c`: fixed SCAN_OFFLOAD_UPDATE_
PROFILES_CMD API3 with an empty64-entry blocklist and up to eight match
profiles; SCAN_REQ_UMAC v14–18 with two native periodic plans, intervals
1–65535seconds, finite counts1–254 and an infinite final count255; an
oversized initial delay clamps to65535seconds. Firmware UID1 is a scan slot,
not an invented host sequence; ordinary scan keeps slot0. The direct SSID
table follows Linux's reversed match/probe ordering, and only requested
probe SSIDs set active channel bits. Filters alone never authorize probes.
The probe MAC/band/common segments retain bounded PHY capabilities and
up to256bytes of structurally valid request IEs. Optional random source
addresses use secure entropy and honor the requested fixed-bit mask.

Active channels use actual NVM plus current native MCC/host policy,
existing Linux optional platform-power ownership and the native SET_DEVICE
power receipt. Unavailable host policy leaves passive discovery available.
No additional Sc board or SMBIOS qualification is invented. The live native
owner continues checking its source, installed policy and cancellation even
without a connected station or traffic. Native fallback-ring MPDUs supply
BSS facts; requested SSID/RSSI filters and channels bound admission. A native
match/iteration callback updates the exact current GET_SCAN cache before
RESULTS outside the device mutex. Copied callbacks retain source/policy and
host scan generation, so retirement or a successor denies stale publication.

STOP sends the actual UID-bound SCAN_ABORT command. SUCCESS/IN_PROGRESS
status requires the matching16-byte UMAC completion; NOT_FOUND is an actual
firmware absence proof. An empty/malformed ACK, unrelated UID or elapsed
host timer cannot prove stop. A lost RF policy does not prevent the private
non-emitting stop attempt; loss of executable/PCI authority or ambiguous
native stop reaches the independent bounded DMA/reset/BME attempt and keeps
uncertain allocations pinned. A dropped STOP waiter leaves that work retained.

Five native Sc cases and three shared deferred-dispatch cases are wired,
covering literal native profiles/plans/probe segments, actual deferred ACK and
GET_SCAN results, dropped START/STOP waiters, foreign completion UIDs, source/
policy loss, malformed abort receipts, passive/pass-all matching and random
probe source bits. This section covers idle Sc station mode. Gen2 API77
idle scheduled scans are §3.55, exact API89/Bz idle profiles §3.59 and
associated MLD coexistence §3.61. Linux MVM explicitly refuses non-idle
scheduled scans, so an associated Gen2
PNO owner is not an additional reference requirement. Physical RF acceptance
remains separate from native QEMU software fixtures.

### 3.54 Wide HostCommand grouping and command metadata

Linux `iwl-trans.c::iwl_trans_send_cmd` normalizes a narrow HostCommand ID
to LONG_GROUP1 on a wide-header transport, except REPLY_ERROR0x02. The
native Hardware command publication follows that rule before queueing its
retained TFH command and correlates the actual legacy group0 response with
the pending long-group request. An explicit command-ID header version stays
explicit; payload-layout metadata never invents version bits. Existing wide
groups keep their identity. This boundary does not change data TX command
headers or unsolicited notification groups.

Command payload lookup separately follows Linux
`fw/img.c::iwl_fw_lookup_cmd_ver`: a narrow command consults group1 metadata.
Raw notification metadata still uses its actual group. Gen2 authentication/
HT and Sc rate-encoding selection use the normalized TX_CMD producer fact,
while retaining every independently required raw RX/TLC/response consumer.
Authored fixtures place TX command/response versions together in the
actual long-group row rather than inventing a group0 command entry. RSS
reported-version admission uses this normalized command lookup; known Linux
capability-backed missing-table defaults remain unchanged.

All seven installed cc/Qu/QuZ API77 images and both installed Sc c103
images report scheduled profile command3 in group1, selecting the eight-
profile584-byte layout. Looking only in group0 would misclassify it as
absent. Actual API77 TX_CMD is group1 command9 with response7; Sc reports
command11/response9. Linux MVM's genuinely absent/pre3 profile fallback
has11 profiles and its TLV18 SHORT_BL selects16 versus64 blocklist rows;
§3.55 applies those facts.
No native profile is inferred from a filename or an unrelated notification.

An independent native literal regression covers all three completion
formats, RSS/profile/SMEM/IGTK HostCommands, REPLY_ERROR, an existing wide
group, explicit header version and exact legacy reply correlation. Its
metadata input deliberately distinguishes raw group0 and normalized group1.
Existing native data-TX literals retain group0 unchanged.

### 3.55 API77 idle scheduled scans

The Gen2 interface uses the shared current-source deferred scheduled-scan
controls with its actual radio generation and native reservation. Linux
`mvm/mac80211.c::iwl_mvm_mac_sched_scan_start` refuses a non-idle vif with
EBUSY; the native owner likewise admits START only from Configured, without
an associated peer, PHY, data queue or authorized port. Native Work retains
all command futures and cancellation independently of a dropped caller.
After accepted START, the actual periodic program, source event authority,
cancellation flag and private nonwrapping scan generation remain owned by
the Device. The command reservation is released after its terminal result,
so an actual STOP can acquire it.

The profile shape comes from the retained executable. Normalized group1
SCAN_OFFLOAD_UPDATE_PROFILES command3 uses eight profiles; a genuinely
absent/unknown/pre3 entry follows Linux's eleven-profile fallback. TLV18's
first word selects the native16- or64-entry empty blocklist through
SHORT_BL; malformed known records fail parsing and complete future words
are ignored as in Linux. All seven installed API77 images report command3
and flags0xfbfb4b7f, selecting eight profiles and64 blocklist rows. The
native UMAC v14–17 body carries firmware slot1 and the shared two-plan
periodic schedule, infinite final iteration, clamped initial delay, match
profiles, direct SSIDs and bounded probe IEs. The shared direct-SSID
builder retains Linux's sparse slots after duplicate probes, first-empty
lookup, wildcard behavior and20-slot bound. Match-only SSIDs do not gain
permission to probe.

An empty frequency list uses NVM channels permitted by the current host
receive policy. Every operation refreshes native MCC. Passive PNO requires
no transmit qualifier. Active probes reuse the existing signed tag6 binding
to the actual hardware MAC, executable/platform and exact ordered channel
set, with the same legacy rates, raw26-byte header and30TU active dwell.
Only the intersection of current NVM/MCC and host policy sets active bits.
SET_CHAINS SAR and SET_DEVICE power receipts precede native profiles and
SCAN_REQ. Optional randomized probe source bits change neither hardware
identity nor the qualified PHY/rate/header-length contract. The existing
secure RNG and fixed-bit mask supply them; no clock-based entropy or new
board prerequisite is added. The supplied per-chain and global limits
continue to bound every periodic iteration. The signed schema encodes no
separate iteration, duration or duty-cycle ceiling.

A queued native MCC change is checked throughout startup before scanner
publication. Once SCAN_REQ may be owned by firmware, the transport retains
a scan watch: CHUB/MCC0xc9 breaks a held command wait immediately rather
than waiting for an unrelated scan receipt or command timeout. The actual
owner then makes the independent bounded DMA/reset/BME stop attempt;
unproven command/RFH allocations stay pinned. A copied result's cancellation
fence closes immediately on this error, while native retirement continues.
The watch clears only after actual UID termination or a proven transport
stop. During a healthy STOP, SUCCESS/IN_PROGRESS still requires exact UID1
completion and NOT_FOUND supplies firmware absence proof. A missing or
malformed status is an error, never a substitute for terminal retirement.

The idle worker processes actual fallback0 Gen2 MPDUs with the48-byte
prefix, applies channel/SSID/RSSI filters and publishes an admitted snapshot
to the current source's GET_SCAN cache before RESULTS. Host observation
bounds are recorded before each actual copy poll, retained per BSSID and
expired after the existing10-second limit; a later match or terminal
notification cannot refresh an earlier beacon's age. The oldest retained
observation bounds the station handoff. An ordinary scan or association
first retires the periodic UID through retained Work, so a discovered BSS
can enter the existing WPA2/SAE/PHY path without leaving a second emitter
live. Dropping that transition's waiter cannot drop its native STOP work.
Disconnect and system suspend use the same retirement path; firmware
recovery discards the old slot and requires fresh native configuration.

Seven native Gen2 cases plus an independent shared-wire literal are wired.
They cover actual command3 and Linux fallback/SHORT_BL profiles, global
qualified power before probes, random source masks, missing-qualifier
passive discovery followed by actual WPA2/DHCP, non-idle refusal, source/
policy/power loss, dropped START/STOP waiters, exact UID and malformed
status handling, observation expiry and MCC loss during held profile or
SCAN_REQ receipts, plus the copied-publication ordering in §3.56.
This completes the intended API77 idle software scope. Exact API89/Bz idle
profiles and associated MLD coexistence are §§3.59–3.61.
Physical RF acceptance remains separate from native QEMU software evidence.

### 3.56 Periodic-result publication and native retirement ordering

Sc and Gen2 use one private nonwrapping epoch gate for scheduled START,
retirement and the complete synchronous result/STOP callback. A copied
result holds that gate through the actual current-source checks, GET_SCAN
cache insertion and event enqueue. Retirement and successor START advance
under the same gate, so a callback either finishes before that transition
or is refused before reaching the shared cache. Another pre-insert atomic
load would not provide this ordering. Natural UID completion also retires
the prior result epoch before stamping its STOP callback. External START
cancellation is checked again inside publication.

Native state/control locks are released before entering the callback.
The callback's existing interface checks read constant station mode and
atomic generation, plus shared current-source/registry metadata; they do
not acquire native state/control. Epoch advancement calls no external code.
No gate spans an await, hardware command or native control callback, and
no current-source, RF-policy or qualification check is removed. Native
retirement still resolves the actual firmware UID or retains the bounded
physical stop attempt and all uncertain DMA.

One native case per family captures real RFH BSS copies and the firmware's
terminal UID across a successor START. The fixture's actual shared source
checks, including the check under the real GET_SCAN cache lock, observe
the held publication gate and verify native state is unlocked. Delayed
result and STOP copies cannot reenter that shared source or overwrite the
successor's actual GET_SCAN BSSID. Passive scans intentionally supply no
transmit-policy fence that could mask a private-epoch error.

### 3.57 API89 retained Ty/So/Ma station continuation (software-validated)

The Gen3 bootstrap selects the API89 Ty/So/Ma GF source from the actual
CSR MAC/RF identity and CDB bit before resolving assets. Ty/So use Linux's
fixed A0 firmware step; Ma retains its actual A/B step. GF+CDB selects the
gf4 filename and requires the matching firmware capability. It never tries
another RF image merely because that file exists. The native identity is
rechecked before startup and after an acknowledged restart. The 0x54f0 So
mapping and Ma API89 range follow Linux's PCI/configuration source.

A separate retained protocol profile admits the actual API89 producer and
consumer set: MAC2/link2, absent-or-old STA1 prefix, PHY4/RLC2, TX_CMD10 and
reply7, RX MPDU5/rate-v2, TLC4/feedback3, key1/TVQM3 and MVM receive-sync1.
Descriptor geometry remains the existing Ax210 format. The common native
Device/Connection owns MLME, security, DMA and controlled-port state; the
profile does not create a second station implementation or grant authority.
MVM's unified initialization is selected independently of descriptor format.
So normal and long-latency/IMR variants use their actual Linux PCI defaults.
RLC2 and the CDB LMAC binding precede the corresponding PHY operation.

MAC2's station HE=1/HE-AP=0 bytes equal the admitted MAC3 subset; link2 keeps
its flags_mask semantics. STA1 uses96 bytes, and STA2 uses104. The common
bounded TLC geometry is projected onto API89's 28-byte station-ID/u16-MCS
v4 payload, preserving every reserved field and bound. Native TX_CMD10,
key/PN ownership, all-queue MVM sync markers and the source-selected FIFO
receipt remain independent prerequisites for HE and TX A-MSDU.

MCC notification5/6 uses the20-byte response shape and its actual v1/v2
regulatory flag meanings; notification8 uses the24-byte shape and newer
flags. Global40/80/160 permissions join per-channel NVM/MCC and host
span admission, including the existing Sc owner. HE prohibition and ETSI
WMM facts retain their source meanings. Power5/8 use the earlier common
MAC identity and per-band prefix, with the full native payload extent.
Optional supplied SAR uses the correct per-chain offset and flags field;
PPAG5 uses its native flags/gain form. Linux's unavailable optional-profile
behavior and all current firmware/PNVM/PCI and host-policy checks remain.
No new board qualification input is introduced for API89.

The production paths and eight native cases are wired: heap-owned actual
Ty/So/CDB/Ma conversations, literal STA1/TLC4/RLC2 and ordered multi-ring
keys, HE/A-MSDU/FIFO bounds, global MCC narrowing for API89 and Sc, ALIVE6
unified receipts, missing-PNVM refusal and exact/current native identity
selection, including the MLD consumer and actual programmed-rate fixtures.
Physical RF and silicon acceptance remain separate from native software
fixtures. The common retained idle PNO owner selects actual API89 UMAC17,
eight profiles and64 blocklist entries (actual TLV18 flags0xdbfb4b7f); its
native periodic conversations are §3.59, and API89 keeps Linux MVM's
idle-only rule (§3.61). API89 6GHz is §§3.63/3.67; EHT and MLO do not apply
to API89 (§3.64).

### 3.58 Exact BzB0 FM/WH core103 continuation (software-validated)

Bz production admission reads and retains the actual CSR MAC/RF/step
before source resolution. The initial profile accepts BZ/BZ_W B0 with
non-CDB FM-C0 or WH-B0 and selects exactly that c103 executable/PNVM name;
it never substitutes another installed RF, step, core or GL image. The
legacy static filename helper is not this native source-selection owner.
Bootstrap checks the retained identity and actual metadata before consuming
an attempt. Hardware repeats current executable/PNVM/PCI admission before
BME and on an acknowledged fresh restart; a changed identity/profile is
refused. Older100, A0/GL/CDB and other source tuples are not admitted.

The retained native protocol, rather than a metadata tuple or descriptor
format, selects MLD's rate consumer. Linux MLD reads v3 NSS/code fields
without an RX_NO_DATA handler; real core103 inventories omit that unused
notification. All reached MAC/link/STA/PHY/TLC and TX/RX/feedback versions
remain checked. MVM retains its distinct full rate-consumer consistency
check. Sc native fixture inventories use their actual MLD v3 tuple; the
existing rate-v2 HTC/NSS/width/replay scenarios use the real API89 MVM
profile instead. Runtime namespace dispatch is exclusive, including when
a retained MLD owner sees an otherwise complete MVMv2 table. A fixture
emits HE data only after the actual TLC programs HE;
narrowed non-HE associations keep the ordinary rate path.

The factual core103 producer/consumer inventory selects the existing MLD
station owner: MAC3/link8/STA2/PHY6, TX11/reply9, RX8/rates-v3, TLC6/feedback4,
MCC8/power10, native key1/TVQM3, RFH2, fixed absent RSS and MLD sync0. ALIVE7
uses144 bytes and MLD's INIT_PHY sequence, independently of API89's MVM
unified initialization. Native station, keys, per-ring replay/reorder,
all-ring prefixes, HE and FIFO-bounded A-MSDU remain with the common owner.
Discrete272b retains Linux's low-latency12000us/no-LTR configuration;
existing integrated7740/4d40/a840 PCI bindings retain low-latency12000us
with LTR2500. The existing exact-subsystem PCI admission for a840 is
unchanged. Optional provided platform limits use their existing current
owner; absence follows Linux, with no new board prerequisite.

Eight heap-owned native cases are wired for actual FM/WH metadata and
Open/WPA2 DHCP/terminal retirement, HE20/40/80 with literal native TLC/FIFO
and plaintext aggregates, PSK-PMF and SAE-EXT-KEY native key/DHCP receipts,
source loss while the final real RX marker is held, actual ALIVE7/INIT_PHY
command literals, incompatible/old ABI refusal before commands, exact
native source selection and denied/revoked identity. They model firmware
execution over owned RAM RFH/TFH. These cases grant no physical RF or
silicon acceptance. Band-qualified 6GHz, EHT/320MHz and MLO are
§§3.63–3.67; associated periodic-scan coexistence is §3.61.

### 3.59 Profile-specific idle periodic-scan regression scope

Two additional native fixtures are wired for the common idle PNO owner
with exact API89 Ty/So/IMR/CDB/Ma and BzB0 FM/WH metadata. The factual
command/capability inventories carry their actual TLV18 flags0xdbfb4b7f;
independent UMAC17/18 literals check1940/1948-byte commands, periodic
offsets584/592 and probe offsets596/604, with eight profiles and64 empty
blocklist entries. The same real delegated Admin/radio lease, retained
START/STOP worker, RFH BSS copy and GET_SCAN cache are exercised for active
and passive requests, terminal stop and subsequent healthy ordinary scans.
A dropped STOP waiter retains the exact firmware UID while a foreign
completion is refused; actual UID termination permits a healthy successor.

These fixtures exercise the existing production periodic runtime without
changing it. Linux MVM's API89 path remains idle-only; associated MLD
periodic coexistence is §3.61.

### 3.60 Forced transport retirement of periodic publications

The native forced-stop owner cancels a live periodic request and retires its
private publication epoch before dropping the scheduled owner. A passive
result has no transmit-policy fence; stopping the transport alone does not
prove that its retained caller, executable or PCI capability was revoked.
The same cancellation/gate rule therefore closes already copied results
even while those actual grants remain current. Natural UID completion keeps
its separate terminal-publication path; an inactive forced stop does not
advance the private epoch again. The existing bounded DMA/reset/BME attempt
and uncertain-allocation ownership remain unchanged.

One native regression holds an actual passive RFH result before shared
cache insertion, runs the forced transport stop, and verifies retained
rings/closed capture. It invokes the actual source and caller again to
exclude a revoked-grant false positive, checks the copy's real private
epoch is retired, then proves no source callback/cache insertion or GET_SCAN
target survives the late publication.


### 3.61 Associated MLD periodic-scan ownership

The retained Sc/Bz MLD owner accepts active or passive periodic scans
while its original station is authorized. API89 MVM keeps Linux
`mvm/mac80211.c::iwl_mvm_mac_sched_scan_start`'s non-idle `EBUSY` rule;
producer metadata or RFH descriptor format cannot switch that namespace.
MLD uses its actual serving firmware link0 and `mld/scan.c`'s low-load
WILD timing (max-out120TU, serving-channel suspend30TU), without creating
another station/PHY, replacing keys or retuning the host PHY. Existing
host/MCC channel restrictions, optional platform receipts and completed
SET_DEVICE limits continue to bound actual probes. A scanner's global
power bound also intersects the already applied home ceiling and remains
a bound after STOP; no new board qualification or duty-cycle input exists.

Native authority combines the unchanged home program with the exact
periodic requester, source socket and scan-policy transaction. A serving
program retains its original width/center/HE/QoS/power and capture epoch;
its shared current-MCC cell updates only from the actual correlated MCC
response. Looser facts cannot expand any issued grant. Width, HE, channel,
power or WMM facts that invalidate home permanently retire its copied
proofs before SCAN_REQ can publish. The short fact-cell lock covers pure
checks only, with no capability/source callback or native await inside it.
Steady-state requester checks run outside native State and match the same
private owner/epoch after reacquisition. Retained key/BA/command waits also
check the typed requester through their native RF fence, so socket loss
cannot hide behind a held maintenance future. Those existing currentness
callbacks acquire neither native State nor the private publication gate.

The worker polls hardware once and keeps ordinary MPDU, beacon, TLC,
EAPOL/rekey, replay/reorder and transmit progress while PNO is live. A
bounded scan pass removes only its own control records, parses BSS facts
without copying ordinary data, and gives the station only its inspected
FIFO prefix; a later UID terminal cannot fall through the unrelated
station decoder. Radio/cache callbacks run after native State/control
release on every outcome. START/STOP waits preserve associated MPDUs.
Healthy explicit or natural exact-UID retirement restores the existing
home policy and invalidates only the scanner. A dropped STOP waiter still
retains the native receipt/UID owner. Source-socket loss follows that same
healthy stop when proved; forbidden home facts, malformed/ambiguous stop
or source loss during uncertain native maintenance use the existing
bounded physical retirement and retain uncertain DMA. Repair admission
cancels the scanner and retires its private publication epoch immediately,
before any already copied radio callback or later physical-stop poll.

Six native fixtures are wired for Sc and Bz associated active/passive WPA2
DHCP/data/BSS/cache/terminal stop, actual wider or forbidding MCC responses
with held home proofs, group rekey across all physical receive rings,
source-close and dropped STOP/foreign UID, live MCC and uncertain abort/rekey
failure plus API89 idle-only refusal, and a64-packet fairness prefix with the
native UID terminal behind it. A separate policy fixture checks sticky
current-MCC retirement and fixed original bounds. The seven cases include
actual current native key-material witnesses and the
repair-admission/passive-deauthentication refinement. Firmware execution and
RF remain fixture supplied; physical qualification is separate from these
software results.

### 3.62 Exact native contiguous160 ownership (software-validated)

The common station path retains raw `NVM_CHANNEL_160MHZ` bits for the
first 51 band-unambiguous NVM channel entries. A hardware SKU flag or a
later permissive MCC reply cannot create those facts. As in Linux
`iwl-nvm-parse.c::iwl_init_channel_map`, factual channel bits allow the local
VHT160 capability. Advertising and use additionally require the retained
source's complete rates-v2 or rates-v3 consumer namespace. Each actual
160MHz operation requires valid raw NVM facts on all eight constituents,
the native MCC global width permission and per-channel width/active facts,
and every overlapping current host rule over the complete occupied span.
Only canonical contiguous centers50/114/163 are admitted; discontiguous
80+80 is not. Band-qualified 6GHz widths are §§3.63–3.65.

The existing shared security-plan `Offer` supplies actual VHT160 operation,
Extended NSS BW/HT CCFS2 and directional peer MCS facts. The native owner
retains that original offer and the selected SAE-H2E parsing fact through
association-response and current-beacon confirmation. It does not derive
160 from an RFH layout, a generic VHT SKU or an AP's primary80 label.
A forbidden full span rebuilds the shared local offer at the genuine
narrower capability before native programming; HE80 remains available
where its own factual offer is valid. Later looser policy cannot enlarge
a copied program. Changed bound operation or capability requires the
existing reassociation/retirement path.

Native PHY bandwidth3 carries the source primary/control/opposite-channel
positions. TLC v6's160 slot (or actual API89 v4 conversion) is distinct from
the <=80 slot for each NSS; the320 slot stays zero. VHT160 honors actual
Extended NSS limits and SGI160. HE has separate directional80/160 maps,
with the existing source SMPS and native STA/LINK/packet-extension owners.
Raw RFH data is checked before CCMP/BA/reorder mutation against the actual
rate namespace, received bandwidth, MCS/NSS and coding/header promise.
The ordinary native DMA/source, key/replay, carrier, IPC and exact terminal
owners remain in force. No physical curve or extra board prerequisite is
invented; provided platform power receipts retain their existing authority.

Six `drivers/wireless/iwlwifi/native160` cases are wired for actual Sc,
API89 CDB and Bz native HE160 Open/WPA2/SAE24-PMF DHCP, a later H2E-selector
beacon against the retained offer, VHT160 and source SGI/TLC
literals, raw NVM and all-eight host/MCC admission including Extended NSS,
actual narrower MCC/host HE80 fallback, bad RFH widths/MCS/NSS followed by
valid same-PN and replay checks, and upper-channel policy loss while a
real native STA receipt is held. They use the existing heap-owned native
TFH/RFH firmware/AP seams. The original shared PHY Offer is
heap-retained only for160MHz, avoiding large copied negotiation state
on the ordinary kernel stack. Firmware/AP execution remains supplied by
the native fixtures; physical qualification remains separate.

### 3.63 Band-qualified native6GHz HE20 continuation (software-validated)

The initial6GHz station owner is a separate explicit-band path on the
admitted Sc/API89/Bz command profiles. `native_band::{Band,Channel}` keeps
NVM indexes, UMAC channel records, RFH copies, candidate-cache entries,
CONNECT/roam frequencies and current station publication proofs distinct
from same-number2.4/5GHz channels. The initial baseline retained59 valid
6GHz tail entries1+4k through233 separately from the first51 entries.
§3.67 extends the actual v5 tail through253 while v4 retains its original
extent. Raw valid/VLP/AFC facts are retained independently of PCI/SKU
inference. MLD consumes actual copied `mac_phy_band[7:6]`; MVM additionally
requires retained TLV API59 (`BAND_IN_RX_DATA`) before any6GHz I/O. A6GHz
copy with a legacy band cannot acquire candidate, PN, BA or reorder state.

One full scan uses bounded native jobs: the legacy51-channel set and the
6GHz59-channel set each reach their own actual terminal. Frequencies are
authoritative; a numeric-only selector retains its legacy interpretation.
The6GHz job stays passive, including non-PSC channels, uses native band2,
non-PSC FORCE_PASSIVE and PSC_NO_FILTER records, and source-qualified fixed
antenna flags. An active request can still probe its authorized legacy job
while its6GHz job stays passive in this initial baseline. §3.65 implements
wider native6GHz, and §3.67 implements source-qualified PSC/RNR active
and PSC/passive periodic6GHz discovery.

The initial join requires an AP20/STA20 HE span, WMM, actual NVM/HE/rate
facts and AP_TX_POWER_CONSTRAINTS_CMD v1. It calls the existing shared
`JoinPlan::prepare_6ghz` with HE6GHz capabilities and SAE-H2E/PMF; Open,
WPA2, HNP-only, absent PMF/HE/band capability and HT/VHT elements or
membership selectors are refused. The station request emits HE, HE6GHz
Band Capabilities and Non-AP STA Regulatory Connectivity without HT/VHT
elements. Native PHY band2, HE-only STA/LINK/TLC, MFP keys, original CCMP
offsets, carrier, IPC and protected DHCP use the existing native owners.

Every overlapping host restriction is intersected with actual NVM and
correlated MCC valid/VLP/AFC permissions for the selected AP power type.
Copied policy fences retain that band/type, the current MCC cell, HE
permission and applied host ceiling. The exact28-byte native AP power
command carries link0, LPI/SP/VLP, five EIRP and sixteen PSD half-dB limits;
its default client category intersects local/regulatory-client TPE values,
keeps127 as no-limit and refuses occupied PSD-128. The existing IEEE TPE
wire parser in `ath11k::mac_frame` is reused without granting ath11k radio
authority. Platform power and REDUCE_TX_POWER receipts remain required.
Following Linux's active-link command ordering, AP constraints complete
after link activation and before station/TX queue creation or SAE TX.
Bound beacons copied during that receipt are checked before first TX.
The installed immutable6GHz snapshot is also checked inside both native
Hardware TX publication paths after the actual credit wait/poll. A bound
stricter beacon beyond Device's64-notification receive budget cannot be
skipped by ordinary or aggregate DATA, and a beacon copied during a credit
poll cannot retain the caller's earlier power view. A rejected publication
denies the native receive epoch and retains DMA for the existing stop path.
SMEM aggregate sizing selects the source CDB LMAC by explicit band:
6GHz channels1/5/9/13 use the same high-band LMAC1 as other non2.4GHz
channels, independently of their low numeric values.

This baseline confirms the exact offered HE/6GHz/TPE response and current
beacon facts; a changed operating/power profile closes TX and requires
reassociation through a new native power receipt in this initial baseline.
§3.67 supersedes the exact-response/TPE restriction with bounded response
refinement and current native-receipt TPE replacement; power-type and actual
PHY/channel changes still require reassociation.

Six `drivers/wireless/iwlwifi/six_ghz` cases cover native Sc/API89/Bz
SAE24-H2E/PMF/keys/DHCP for LPI/SP/VLP; v5 tail bounds and two terminal jobs
with a same-BSSID2.4/6GHz alias; security and absent MVM API59 before I/O;
TPE/PSD and current host/NVM/MCC AP-type limits; wrong RFH band/rate before
valid same-PN/replay; and tightened AP TPE or dropped host-policy ownership
while the real AP power receipt is held. Existing cases also check native
ordinary/aggregate IPC DATA behind64 copied notifications and a stricter
bound beacon, a stricter descriptor copied by the native credit poll,
and unequal actual LMAC0/LMAC1 FIFO limits with a small valid aggregate and
oversized-to-LMAC1 single-frame fallback.

Primary layouts and ordering: Linux7.3-rc7
`iwl-nvm-parse.{c,h}`, `fw/{file.h,api/{rx,scan,phy,power}.h}`,
`mld/{scan,power,rx}.c` and `mvm/scan.c`; shared security/HE policy remains
owned by `wireless/src/association/{six_ghz,he,sae_join}.rs`.

### 3.64 Native single-link EHT implementation (software-validated)

**Source contract.** `sc_eht` admits only the already supported Sc A0 and
Bz B0 non-CDB core103 station producer/consumer profiles with actual FM/WH
RF/stepping facts. EHT comes from Linux's RF configuration, independently
of the HE NVM SKU and raw channel/stream facts: there is no invented NVM
11be bit. GF, API89 and Gen2 do not acquire EHT through an enum, firmware
name or a generic VHT/HE SKU. Actual WH subsystems0514/4514 select Linux's
non-EHT AX221 configuration. Bandwidth-limited subsystem bit9 and exact
Killer1730/1731/1735/1736 matches cap160; the more-specific full-bandwidth
Killer matches retain their actual source limit. This single-link profile
emits no320 capability; §3.65 adds 320MHz for full-bandwidth sources.

The native boot owner retains the actual ALIVE7/8 SKU after the existing
PNVM selection and initialization boundary. A nonzero SKU must match all
three PNVM words and the actual CSR MAC/RF selector. The FM reduced-SKU
bit25 is retained independently of WH and PCI bandwidth limits; the bounded
MCS0..11/no320 local profile remains valid on reduced FM. Zero SKU follows
the existing boot contract without inventing a board-data requirement.
Current source/capability and native RF policy proofs still govern I/O and
publication. EHT admission rechecks the retained PCI/subsystem/CSR identity.

**Native station path.** The shared non-MLO EHT plan is used only with
WPA3 and actual PMF. Mandatory membership selector121 requires EHT; Open
and WPA2 can retain a genuine HE path only when the peer does not mandate
EHT. The native MCCv8 `REG_CAPA_V5_11BE_DISABLED` bit8 is separate from HE
bit13. Initial and current copied regulatory programs preserve this fact,
so a later EHT prohibition retires an EHT program even when HE remains legal.

The bounded profile carries MCS0..11 and at most two streams on existing
2.4/5GHz20/40/80/160 and AP20/STA20 six-GHz spans, with actual raw NVM and
full MCC/host span checks retained from §§3.62–3.63. The station emits its
actual EHT capability and keeps the original shared offer across response
refinement. TLCv6 uses native EHT mode4, independently intersects local TX
with AP RX in every <=80/160 slot, caps response changes by the original
offer, and applies static-SMPS limits. The320 matrix stays zero. Actual
negotiated HE coding flags remain applicable; optional EHT extra-LTF and
beamforming promises remain absent.

The response-bound MAC_CONFIGv3 also sets its byte-sized EHT support field
at byte26, alongside actual HE at byte24; HE AP, UHR and reserved fields
remain zero. The native fixture observes the complete52-byte payload and
asserts those literal fields. TLC mode4 alone does not enable the MAC's
EHT interpretation.

STA_CONFIGv2 adds the actual EHT A-MPDU exponent extension and EHT packet
extension thresholds. EHT PPE inherits absent RU widths within each NSS;
missing EHT PPE uses HE thresholds with EHT nominal-padding handling,
instead of treating an HE matrix as an EHT alias. PHY_CONTEXTv6 retains a
zero puncture mask only for an unpunctured shared selection. LINK_CONFIGv8
keeps the proven HE color/UORA/MU-EDCA facts; enum/MLD address fields do not
create multi-link ownership. Original native rate-v3 EHT format5, width,
NSS, MCS and coding/GI/LTF bounds are checked before PN/BA/reorder mutation.
UHR,320 and unsupported extra-LTF/beamforming/duplicate forms are refused.
Current bound AP EHT capability/operation changes require reassociation.

**Evidence.** Six cases in
`drivers/wireless/iwlwifi/eht` compose native Sc/Bz FM/WH scan, SAE24/PMF,
keys and encrypted DHCP with literal request/TLC/STA assertions; actual
ALIVE/PNVM/SKU/RF/subsystem boundaries; security, MCC, missing-response and
puncturing refusal; distinct directional width maps and response limits;
EHT PPE inheritance; original RFH invalid-rate/same-PN behavior; and held
STA/drop plus current-MCC copied-proof retirement. No physical Wi-Fi
qualification is claimed.

**Separate continuations.** §3.65 implements320MHz, including source-qualified
NVM/MCC and all sixteen20MHz constituents, actual EHT operation/control-position/
rate contracts and native6GHz wider power ownership. The non-AP MLD is
§3.66. Optional EHT4096QAM/MCS12–13, extra-LTF, beamforming and dynamic
puncturing remain explicit, unadvertised follow-on scope. The
admitted-profile single-link EHT baseline is complete.

### 3.65 Native contiguous6GHz widths through EHT320 (software-validated)

**Actual source and channel facts.** The admitted §3.64 Sc/Bz FM/WH core103
owner emits320 support only for the actual full-bandwidth RF/subsystem
configuration and an unreduced FM SKU. WH bit25 is not an FM reduced-SKU
alias. Exact limited160 subsystem matches and more-specific full-bandwidth
Killer matches retain their independent Linux configuration semantics.
Gen2 and the admitted API89 Wi-Fi6/6E profiles do not acquire EHT320 support.
MCCv8 bit16 permits320 independently of the HE/EHT prohibitions.

`six_ghz_span` retains an explicit primary band, true selected center and
width and checks every occupied20MHz channel before native PHY publication.
Both320 rasters and every primary position are supported on complete native
NVM spans within channels1..233. All sixteen actual raw NVM VALID facts,
MCC VALID/ACTIVE/non-radar facts, AP-type limits and overlapping current host
restrictions must permit the320 span. Linux has no NVM_CHANNEL_320MHZ bit;
NO_160 is independent of NO_320. The native owner therefore preserves the
actual40/80/160 NVM/MCC facts for narrower operation without inventing a320
bit or requiring160 permission on every320 constituent. A missing wide-span
fact selects a genuine primary160/80/40/20 shared plan, not a relabelled PHY.
The shared planning ceiling also bounds HE40 independently of its joint40/80
capability bit. Current copied MCC/host programs retain the complete span.

**Native command, power and receive ownership.** HE capabilities describe
at most160; EHT carries the actual optional third320 matrix. PHY_CONTEXTv6
width4 uses the extended control-position bit and matching secondary position.
TLCv6 mode4/width4 retains separate directional <=80/160/320 matrices; the
bounded320 local matrix promises only MCS0..9, which also remains valid on
Linux slow-PCIe/FORCE_URM sources. MAC/STA/link/key authority retains §3.64's
response and native receipt ordering. Optional EHT prohibition retains a
genuine HE6GHz plan when the AP does not require EHT.

AP_TX_POWER_CONSTRAINTS_CMD retains its five EIRP slots and sixteen PSD slots.
The N primary-HE-block and K remaining-channel TPE values are reordered by
actual AP frequency before selecting the native occupied span. Every occupied
-128 PSD value refuses publication; a prohibition outside a narrower selected
span does not leak into it. Bound live/response operation or power changes
require reassociation. The final-send gate remains after native credit polling
and at both actual assisted publication boundaries, including a stricter TPE
beyond the64-notification receive budget. Current MCC320 withdrawal invalidates
all copied programs even when HE and EHT remain legal.

Original RFH-v3 EHT format5 width4, all directional local RX maps, separate
above80 STBC promises and source-qualified MCS/GI/coding bounds are checked
before PN/reorder mutation. Wrong-band numeric aliases, HE320, UHR and
unadvertised MCS10+/extra-LTF/beamforming/duplicate forms are refused. Existing
band-qualified receive, key and LMAC FIFO ownership is retained.

**Evidence.** Six cases in `drivers/wireless/iwlwifi/six_ghz_320`
cover Sc/Bz, both rasters/all primary positions, real20/40/80/160 operation,
RF/SKU/subsystem/MCC fallback, every constituent NVM/MCC hole, raw NO_160
independence, overlapping host/AP-type restrictions, literal N/K/fifth-EIRP
power bytes, occupied PSD prohibition, original invalid RFH/same-PN behavior,
queued power tightening, copied-proof retirement and dropped held-power
owners. Physical acceptance remains separate. Active/RNR/periodic 6GHz
discovery is §3.67 and multiple live MLO links are §3.66.

### 3.66 Bounded native non-AP MLD: single-link baseline and multiple links (multiple links pending validation)

**Identity and actual native source.** On the already admitted §3.64 Sc/Bz
FM/WH core103 EHT source, an AP Basic Multi-Link element opts the station
into the shared single-link MLD JoinPlan. Actual WPA3/PMF, the current RF/
ALIVE/PNVM source, native firmware tuple and the existing host/MCC/span
proofs remain prerequisites. The normal non-MLD and non-EHT owners retain
their existing path. No MLO capability follows from an MLD-named command
or a generic HE/VHT SKU.

The immutable native binding retains separate logical MLD and physical link
MACs, the actual physical band/channel, AP spec link0..14, and the explicitly
owned firmware link0/station0. The AP spec id never selects an arbitrary
firmware queue, station or packet-key mask. LINK_CONFIGv8 byte166 is an ADD
fact: the inactive default link is removed/re-added with its actual spec id
before PHY binding. MAC_CONFIGv3's actual local MLD address and byte24 HE/
byte26 EHT are acknowledged before AP STA creation, enabling the firmware's
source-correct address translation. STA_CONFIGv2 retains distinct peer MLD
and physical peer-link fields. Terminal teardown restores the ordinary
inactive default link only after station/queue/PHY retirement.

**Management, packet crypto and capture proof.** Native explicit-link
management is projected to the physical radio addresses before publication,
as in Linux `mld/mac80211.c`; SAE/PMK/PTK and Basic ML identities remain
logical. Every authentication transaction carries the canonical Basic ML
trailer. Its exact negotiated peer is validated separately before stripping
the trailer for SAE crypto; the association response must confirm the same
MLD/link context and cannot add another requested link.

Unicast DATA has logical MLD A1/A2 in its CCMP AAD and A2 nonce, with physical
link addresses on air; firmware translates after TX encryption. Group DATA
and management preserve physical-link crypto identity. Linux's RX original
`link_addrs`/AAD override applies only to non-data management. The native
consumer requires actual original RFH firmware-link, station, band, channel
and receive-epoch ownership before a translated unicast header can enter
EAPOL, PN or reorder state. Unicast DATA requires the owned station0 result;
multicast/management retain their physical header form. There is no generic
accept-either address or decrypt fallback. A-MSDU outer A3 carries the proper
BSSID, logical before native MLD firmware translation, with physical source
proof retained independently of inner MSDU addresses.

Deferred MLD EAPOL records retain a bounded exact-frame digest and capture
epoch minted only after this original native admission. Processing consumes
that proof; direct Ethernet bytes or a stale capture cannot reuse a logical
peer's key-install authority. The final native TX gate checks pending bound
MLD facts after credit polling and at both publication boundaries, including
a changed Basic ML peer beyond the64-notification processing budget.

**Key and terminal ownership.** The native Session validates the M1 AP MLD
MAC before PTK derivation or a rekey nonce, repeats its own MLD MAC in M2,
and derives PTK from the logical MLD pair. Original EAPOL descriptor/MIC and
AES-unwrapping gates precede shared authenticated M3/group Link/MLGTK/MLIGTK
validation. Exact selected spec-link, physical peer and AP RSNE/RSNXE are
bound together; mixed legacy or other-link group keys are refused. Native
GTK and IGTK floors come from the selected per-link KDE, not a legacy outer
RSC. Existing native receipt, history, reinstalls and RX-marker rules govern
actual station0 packet keys and controlled-port publication.

For MLD pairwise rekey, the new KCK authenticates M4 while its outer packet
remains protected by the still-installed old native TK. The driver awaits
that exact native TX terminal receipt before removing/replacing the TK and
committing the new RX epoch. Initial association retains its existing held
key/M4 ordering. A dropped caller or lost source/policy never releases
uncertain DMA or opens the port around the retained owner.

**Single-link evidence.** Six cases in
`drivers/wireless/iwlwifi/mlo` include four native Sc/Bz5/6GHz compositions
and two native Session vectors. They cover literal early MAC/LINK/STA
ordering and spec14 versus firmware0, real H2E/AKM24/PMF/DHCP, original
RFH negatives followed by valid same-PN delivery, response/context loss,
deferred-byte proof refusal, queued peer change, actual group/pairwise rekey,
physical group DATA crypto/PN replay, and dropped held-IGTK ownership. The
Session vectors use independently generated logical KDF bytes and authored
per-link KDE floors. The device-side fixture requires the actual observed
native command graph before any address projection and verifies genuine
class-specific AES/MIC wire data using the one AP packet-number owner.

That baseline is a single associated link, with no EML or extra-link
request, and is software-validated. The multiple-active-link owners below
are the `mlo` row in `research/implemented-pending-validation.tsv`: its
x86_64 kernel tests pass, while aarch64 and hardware validation are pending.

**Multiple-active-link parsing and policy.** The
shared Basic MLE parser retains common-info Medium Sync Delay, EML
Capabilities and MLD Capabilities in Linux `ieee80211-eht.h` presence
order, plus bounded per-STA profile headers (link id, COMPLETE, STA MAC)
per affiliated link. `EmlCapabilities` mirrors Linux's EMLSR padding/
transition delay and transition-timeout helpers and carries Intel's
`IWL_MLD_EMLSR_CAPA`, which only a multiple-link request carries (below).
A single-link context still refuses any affiliated profile in a response.

`sc_mlo::Binding` is split into a primary `LinkOwner` (spec link, FW
link, FW STA, channel, physical own/peer link MAC) and at most one
secondary owner (`IWL_FW_MAX_ACTIVE_LINKS_NUM`=2). RX admission, explicit
management projection, LINK_CONFIG/STA_CONFIG per-link fields and bound
beacon proof all resolve through exactly one owner; only further-link
activation (below) populates the secondary slot.
`FwIds` allocates firmware link/station ids lowest-free (Linux
`IWL_MLD_ALLOC_FN` with `IWL_MLD_DIS_RANDOM_FW_ID`), bounded by the actual
`FW_NUM_LINKS`/`FW_NUM_STATIONS` TLVs; an absent link-count TLV admits no
extra link, as Linux's zeroed `num_links` does.

`sc_emlsr` holds the pure EMLSR decision state mirroring Linux
`mld/{mlo.c,mlo.h,iface.h,constants.h}`: blocked/exit reason masks,
`iwl_mld_vif_has_emlsr_cap` (authorized station, NVM 11be, AP EMLSR bit,
non-CDB; admitted Sc/Bz profiles already refuse CDB capability40),
per-link RSSI/BT/CSA disallowance, the 5GHz UNII separation and
bandwidth-ratio channel-load pair rules, pair grading and link selection,
block/unblock, the 30s/300s/600s exit prevention, ESR_MODE_NOTIF v2
recommend-leave and EMLSR_TRANS_FAIL_NOTIF v1 keep/disconnect handling,
and the MAC client `esr_transition_timeout` clamp. Three cases in
`drivers/wireless/iwlwifi/mlo` cover these vectors; one shared case covers
EML/affiliated parsing.

The native (re)association request inserts the Basic MLE immediately
before EHT Capabilities, as mac80211 `ieee80211_add_link_elems` does
(after the Reassociation Request current-AP field when roaming).

**Further active link ownership.**
`sc_mlo::Binding::with_secondary`/`without` install or drop the
one further owner, refusing any spec link, FW link, FW STA or physical
address that aliases the association link or the MLD addresses.
`Binding::sta_mask` is Linux `iwl_mld_fw_sta_id_mask`. `PhyIds` mirrors
`iwl_mld_allocate_fw_phy_id` (NUM_PHY_CTX=3, PHY0 retained).
`activate_further_link` drives, in mac80211 `_ieee80211_set_active_links`
order: LINK ADD (inactive, spec link id) -> PHY ADD -> LINK MODIFY
RATES_INFO with the PHY id -> link STA ADD -> `iwl_mld_update_sta_resources`
(SCD_QUEUE_CONFIG MODIFY of every allocated queue, SEC_KEY MODIFY of the
pairwise key, RX_BAID MODIFY) -> LINK MODIFY ACTIVE -> that link's
GTK/IGTK/BIGTK on only its link STA (`iwl_mld_get_key_sta_mask`).
`deactivate_further_link` is the inverse (deactivate, PHY REMOVE, group
key REMOVE, narrowed resources, STA_REMOVE, LINK REMOVE). TX queues must
be idle; a queue REMOVE names its current full STA mask (`iwl_mld_remove_txq`).
A failure after the first device-visible command fails the device instead
of guessing firmware ownership. Pairwise PN and reorder (BAID) state stay
MLD-wide as in Linux; per-link group keys carry their own RX PN floor.
The caller supplies PHY/LINK/STA bodies built from the further link's
own accepted facts (`Connection::activate_mld_link`, below).
Two cases in `drivers/wireless/iwlwifi/mlo`:
`smoke_iwl_mld_further_link_owner_and_sta_mask`,
`smoke_iwl_mld_further_link_key_queue_baid_bodies`.

**Native multiple-link association.**
`Connection::associate_mld_links(hw, local, beacon, auth, tx_chains,
local_phy, further: Vec<MldLinkCandidate { beacon, own_link }>)` requests
further affiliated links (mac80211 `ieee80211_mgd_assoc`) only for a fresh,
non-P2P, 2.4/5GHz SAE/PMF EHT MLD owner on the Sc/Bz MLD ABI (not MVM API89).
Each candidate gets the association link's native local-PHY admission on its
own channel (160MHz only with a permitted span there) and
`sc_security::Profile::negotiate_links` prepares
`JoinPlan::prepare_mld_links`; a candidate the shared plan refuses is not
requested, and the association-link security/MLD facts must be unchanged.
The native request inserts `JoinPlan::mld_request_element` against its own
frame before EHT Capabilities. The response's association link keeps the
native checks; `accept_mld_links` then validates per-STA statuses
(`ieee80211_assoc_success`), and each accepted link must pass
`sc_mlo_assoc::Admission::accept` from its own beacon and inherited response
view: WMM, shared-offer PHY parse, response confirm, HE/EHT profiles,
MCC width, host/firmware span power min AP power, and native rates. Any
accepted link failing that fails the association, as mlme.c does. Accepted
links become valid but inactive (`ieee80211_vif_set_links`: one active link
on a station).

The secure session binds each accepted link with its own beacon RSNE/RSNXE
(`Session::with_further_links`): M2 carries their MLO Link KDEs and every
M3/group message must deliver each link's MLO GTK (and IGTK with PMF). A
further link's keys are recorded in the connection's history and retained
for activation; an active link's changed keys are replaced on its link STA
only. The pairwise key spans `Binding::sta_mask`.

`Connection::activate_mld_link(hw, link_id)` (authorized, keys present, no
active further link) drains TX, allocates FW link/STA ids from the actual
NUM_LINKS/NUM_STATIONS facts and a PHY id, builds PHY/LINK/STA bodies with
the same station_api builders from that link's own facts plus a per-link
REDUCE_TX_POWER (SET_LINK, its FW link id, v10/v11 only; Linux
`iwl_mld_set_tx_power`, sent after channel assignment), runs
`activate_further_link`, then configures TLC for that link STA only
(`iwl_mld_config_tlc_link`, sta_mask BIT(fw_sta_id)).
`deactivate_mld_link` is the inverse; the link stays valid with its keys.
Beacon/probe proof for every owner, including an active further link, goes
through `Binding::confirm_mpdu_beacon` (that link's spec id).
`mld_valid_links()`/`mld_active_links()` report the masks. Cases:
`smoke_mld_native_owner_request_element_and_link_statuses`,
`smoke_mld_multi_link_m2_link_kdes_and_per_link_group_keys`.

**MLO Link KDEs.** The M2/M3 MLO KDE encoding follows w1.fi hostap master
(fetched 2026-11-03): `src/rsn_supp/wpa.c` `wpa_mlo_link_kde`,
`wpa_supplicant_validate_link_kde`, `src/common/wpa_common.{h,c}`
`RSN_MLO_*`/`wpa_parse_generic`, and hostapd `src/ap/wpa_auth.c`
`wpa_auth_validate_ml_kdes_m2`/`wpa_auth_ml_kdes`. The Link KDE layout is
selector 00-0F-AC:19, Link Information = link id with RSNE/RSNXE bits clear,
and the station link MAC. (1) M2 names every *requested* further link,
accepted or rejected, in ascending link id order (`sm->mlo.req_links`);
hostapd counts rejected links and refuses an M2 that lists only the accepted
ones. (2) M3 must carry a Link KDE for every requested link including a
rejected one (its AP address and beacon RSNE/RSNXE); a rejected link's GTK is
not consumed. `Session::with_further_links` therefore binds every requested
link with `FurtherLinkSecurity::accepted`. (3) Per-link KDEs for a link that
was never requested are ignored (hostapd sends a Link KDE for every affiliated
AP), and reserved Link-Information/GTK/IGTK bits are ignored on receipt as
`wpa_parse_generic` does; link id 15 is refused.

Group-addressed data received on an active further link (owner resolved
from the firmware link, `Binding::receiving_link`) is checked against that
link's own `frame_api::GroupReplay` (per key index and TID), swapped in
around the shared RX path: mac80211 resolves a group frame's key on the
receiving link (`rx->link->gtk[idx]`, rx.c) with its own `rx_pn`. Pairwise
PN, duplicate and A-MSDU state stay MLD-wide. A changed further-link GTK
adopts its authenticated KDE floor; an identical retransmission never
resets it. Multicast stays on fallback queue0.

Linux allocates FW link, link-STA and PHY ids from one device-wide pool
(`fw_id_to_bss_conf`, `fw_id_to_link_sta`, `used_phy_ids`). A live P2P
DEVICE session's fixed FW link1, last-station aux id and PHY1 are
claimed in `Hardware::mld_fw_ids`/`mld_phy_ids` before a further link
allocates, and P2P START refuses while a further link is active.
Cases: `smoke_iwl_mld_shared_id_pool_and_per_link_group_replay`
plus the extended `smoke_mld_multi_link_m2_link_kdes_and_per_link_group_keys`.

**Multiple-link caller, EMLSR runtime and per-link BIP.** A fresh
station CONNECT (`device.rs` `associate_in_domain`, not P2P client, not
roam) supplies `MldLinkCandidate`s through
`sc_mlo_assoc::scan_candidates`: every other affiliated AP of the
association BSS's AP MLD whose own beacon the most recent scan received
(`State::scan_seen`, cleared at each scan start; iwl mld
`iwl_mld_set_link_sel_data` ignores a BSS not seen in the last MLO scan).
Each must pass cfg80211 `cfg80211_mlme_check_mlo`/`_compat` against the
association link: Basic MLE with a link id, the same AP MLD address, EML
capabilities and MLD capabilities/operations, BSSID not our address; one
entry per link id, ascending. Every link gets a fresh random locally
administered unicast address (mlme.c `ieee80211_mgd_assoc`
`eth_random_addr`), distinct from the MLD address, every other link
address and every scanned AP. Without entropy nothing further is
requested. Extended MLD capabilities are not compared (not parsed).

A multiple-link request carries Intel's `IWL_MLD_EMLSR_CAPA`
(`EmlCapabilities::INTEL_MLD_LOCAL`) as mac80211 copies the station
`wiphy_iftype_ext_capab`, and MLD Capabilities/Operations 0x0020 (TTLM
negotiation SAME, §3.160); link reconfiguration is not claimed. A
single-link MLD request is
unchanged. The AP MLD's response Basic MLE EML capabilities and medium
sync delay (mlme.c `vif->cfg.eml_cap`/`eml_med_sync_delay`, default
0x10ac) fill MAC_CONFIG client `esr_transition_timeout` (clamped to
64TU) and `medium_sync_delay` at offsets37/38 of the associated MAC
MODIFY (mld/iface.c `iwl_mld_mac_cmd_fill_sta`). Linux has no station EML
OMN sender (mac80211 ap.c only handles the AP side); the firmware sends
it (`iwl_esr_trans_fail_code` names its OMN TX failures), so none is built.

`Connection::receive_packet_checked` routes MLD notifications
(mld/notif.c): MISSED_BEACONS_NOTIF v5 (link.c
`iwl_mld_handle_missed_beacon_notif` thresholds 6/19 connection loss,
5+5 both-link and 15 single-link EMLSR exit), ESR_MODE_NOTIF v2
recommend-leave and EMLSR_TRANS_FAIL_NOTIF v1. Connection loss is an
error, so the device performs its ordinary bounded stop; a requested
single-link set is applied by maintenance (`service_active_links`,
`ieee80211_set_active_links_async`), which deactivates/activates the
further link with TX drained. `Emlsr::links_activated` tracks every
activation. Malformed notifications are dropped.
`emlsr_capable()` is `iwl_mld_vif_has_emlsr_cap` for the association.

Group-addressed robust management received on an active further link is
verified with that link's own IGTK/BIP replay store
(`ValidLink::mfp`), adopted from its authenticated MLO IGTK KDE IPN; an
identical retransmission keeps the floor (mac80211 rx.c resolves the
group key on `rx->link`).

Cases: `smoke_iwl_mld_scan_candidates_same_ap_mld_fresh_links`,
`smoke_iwl_mld_missed_beacons_exit_emlsr_and_connection_loss`.

**Link grading and automatic selection.** `sc_emlsr::link_grade`
is link.c `iwl_mld_get_link_grade` for 2.4/5GHz links: the five
bandwidth RSSI-to-grade tables (2.4GHz/5GHz columns at 20/40MHz), a zero
RSSI taking the lowest line, scaled by the available channel load and
`iwl_mld_apply_puncturing_penalty` (punctured EHT operation is refused at
admission, so accepted links pass 0). Channel load is
`iwl_mld_get_chan_load`: the beacon's five-byte BSS Load utilisation minus
our own PHY load, else the 30/15/0 percent band default. A 6GHz link
grades on the 5GHz column after its RSSI adjustment (§3.163).

A multiple-link station, once authorized, sends SYSTEM_STATISTICS_CMD
(group 2, 0xf) clear and periodic-5s bodies (mac80211.c
BSS_CHANGED_ASSOC, stats.c), and blocks EMLSR for TPT (mac80211.c
AUTHORIZED). STATISTICS_OPER_NOTIF v3/v4 (exact 444/492 bytes) per-PHY
loads update `channel_load_by_us` and the halved running
`avg_channel_load_not_by_us` of every PHY with a channel context
(`iwl_mld_fill_chanctx_stats`, >100 dropped, unknown keeps the average).
RX data MPDUs are counted per RX queue and firmware link
(`iwl_mld_count_mpdu_rx`, 5s window while TPT-blocked); crossing 400
unblocks TPT. While unblocked, `iwl_mld_emlsr_check_tpt` runs every 5s:
fewer than 400 TX and RX MPDUs re-block TPT, and after a full EMLSR window
a secondary link under 10% (TX>3000 or RX>400) exits for LINK_USAGE.
Prevention expiry (`iwl_mld_emlsr_prevent_done_wk`) and a full TPT unblock
request the internal MLO scan (`iwl_mld_unblock_emlsr`).

The internal MLO scan (`iwl_mld_int_mlo_scan`) is a passive UMAC scan of
every usable link's channel with NTF_START, priority EXT_4, the serving
firmware link and the associated low-load timing, firmware UID0; it waits
5s after a link activation and never overlaps a periodic scan (each refuses
the other). Its scan-start notification sets the selection time; beacons
or probe responses from an affiliated AP on its own channel received after
it record that link's RSSI and BSS Load. On completion (aborted too)
`_iwl_mld_select_links` grades every seen valid link within 5s of the
start and requests the best single link or EMLSR pair (`Emlsr::select`,
pair state with real PHY loads); `service_active_links` applies it with
TX drained, so EMLSR is entered automatically when Linux's rules allow.
Not consumed: BT-coex notifications (BT treated inactive), low-latency
classification, CSA state on links, TX MPDU counting (TX completions are
not attributed per link; RX alone can unblock as in Linux's per-direction
check) and the channel-load level rescan (`iwl_mld_emlsr_check_chan_load`).
Cases: `smoke_iwl_mld_link_grade_tables_chan_load_and_puncturing`,
`smoke_iwl_mld_stats_tpt_and_internal_mlo_scan_selection`.

**Primary-link switching and further-link RX.** An active-link
set is applied as mac80211 `_ieee80211_set_active_links` drives iwl mld:
every named link must be valid with its keys, at most two; new links are
added before removed ones are released (removal first only when adding
would exceed two). A set naming only a further link is a primary-link
switch: that link is activated (if inactive), then the association link is
deactivated in the further-link removal order (LINK MODIFY inactive, PHY0
REMOVE, its GTK/IGTK REMOVE on STA0, queues/pairwise key/BAIDs narrowed to
the further STA, STA0 REMOVE, FWlink0 REMOVE). `sc_mlo::Binding` keeps the
association link's fixed identity (`association()`) separately from the
serving owner (`primary()`, used for management projection and the internal
MLO scan's serving link); `without(spec)` promotes the remaining owner. The
association link's final post-response PHY/LINK/STA/TLC bodies are retained
(`AssociationBodies`) and restore it with exactly FWlink0/STA0/PHY0, its
committed power (SET_LINK FWlink0), its current GTKs at their RX PN floor
and IGTKs, then TLC for STA0 (`iwl_mld_config_tlc_link`). While inactive,
association-link GTK/IGTK rekeys update host state only and its AP power
update waits; disconnect first returns to the association link alone.
Further-link ids claim every active owner's FW link/STA and PHY.

RX admission follows the receiving owner: `admits_channel` accepts the
channel of the owner the firmware link names, data rate
admission uses that link's own negotiated PHY/HE/EHT, and a further link's
beacon refreshes the host beacon monitor without being compared with the
association link's PHY/power facts (its MLE was proven per link). Group
replay and BIP resolve the association link by its fixed spec id.
Case: the extended `smoke_iwl_mld_further_link_owner_and_sta_mask`.

**Missed-beacon completeness.** MISSED_BEACONS_NOTIF follows
all of link.c `iwl_mld_handle_missed_beacon_notif`: more than
IWL_MLD_MISSED_BEACONS_THRESHOLD (8) beacons missed since the last RX raise
`ieee80211_cqm_beacon_loss_notify`, emitted as nl80211 NOTIFY_CQM with the
`NL80211_ATTR_CQM_BEACON_LOSS_EVENT` flag (`cfg80211_cqm_beacon_loss_notify`,
no peer address), and outside EMLSR request the internal MLO scan to switch
to a better link (the scan's selection may switch the primary link).
In EMLSR the current link is also left at 11 missed beacons when another
link's beacon last reported its BSS Parameters Change Count
(`bss_param_ch_cnt_link_id`, IWL_MLD_BCN_LOSS_EXIT_ESR_THRESH_BSS_PARAM_CHANGED).
`Emlsr::update_bss_param` is mlme.c `ieee80211_mgd_update_bss_param_ch_cnt`
for each beacon of an active link: RNR TBTT entries (>=16 octets) of the
same AP MLD ID (shared `BasicMultiLink::mld_id`, 0 when absent) move a
valid link's count/reporter only on change; the beacon's own Basic MLE
count re-records its own link; 255 is ignored. The reporter defaults to the
link itself, as mlme.c sets at association. The host's 10s beacon monitor
remains as the fallback (mac80211's own monitor is off under iwl mld's
CONNECTION_MONITOR). These paths run for MLD associations only.
Case: `smoke_iwl_mld_missed_beacons_cqm_rescan_and_bss_param_changed`.

**Advertised TID-to-link mapping.** mlme.c's advertised TTLM is
ported (`sc_emlsr::{parse_adv_t2l, response_dormant, TtlmState}`): elements
(ext id 109, at most two, `ieee80211_tid_to_link_map_size_ok`) must map
both directions with every TID on the same non-empty link set or the
default mapping. An association response may carry one mapping already in
effect that maps a valid link; the other valid links start dormant
(`ieee80211_assoc_success`); an invalid one fails the association. Unlike
mac80211, a response that makes the native association link itself dormant
is refused rather than served by another link at once. Each beacon of an
active link runs `ieee80211_process_adv_ttlm` with its TSF: a switch time
(TSF bits 10..25, underflow 0xff00 ignored) schedules the switch 100ms
early; at the due time links outside the map become dormant and active
links keep only mapped ones, else the lowest usable link serves (which may
switch the primary link); no mapped valid link disconnects
(`ieee80211_ttlm_set_links`). A withdrawn active mapping returns to the
default (no dormant link); a withdrawn planned one is cancelled; an invalid
advertised element disconnects. Dormant links are not usable: they are
never activated, graded or scanned (`ieee80211_vif_usable_links`).
Negotiated TTLM is §3.160; ML reconfiguration is §3.161.
The expected-duration field is parsed only, as in Linux.
Case: `smoke_iwl_mld_advertised_ttlm_dormant_links_and_switch`.
The single-link MLD FakeAp fixture (`sc_mlo_native_tests.rs`) requires
the associated MAC_CONFIG to carry esr_transition_timeout 0 and the
0x10ac default medium sync delay, since its response Basic MLE (control
0x0110) has no EML capabilities or medium sync delay.

**Public multiple-link surface.** The native MLD `Device` reports
`supports_mlo()` exactly when its admitted PHY is EHT (mld/mac80211.c
`iwl_mac_hw_set_wiphy` sets WIPHY_FLAG_SUPPORTS_MLO for an 11be NVM; the
native EHT PHY already requires the NVM/TLV 11be facts). Its station
`IftypeExtendedCapability` record then advertises IWL_MLD_EMLSR_CAPA
(`EmlCapabilities::INTEL_MLD_LOCAL`, 0x0033: EMLSR, 32us padding, 64us
transition delay) — exactly the EML Capabilities its multiple-link request
carries, and from IWL_MLD_CAPA_OPS the TTLM negotiation field (SAME,
0x0020, §3.160). Link reconfiguration support and the UHR ML
power-management EXT_MLD bit are not advertised (§3.161; UHR ML power
management is not implemented), and no `ext_capa_base` Extended Capabilities bit is
claimed (the native request carries no Extended Capabilities element), so
the record's EXT_CAPA/mask are empty. Further links are requested only
through `associate_mlo` (CONNECT with `NL80211_ATTR_MLO_SUPPORT`,
`CONNECT_REQ_MLO_SUPPORT`; never for a P2P client); plain `associate` keeps
the landed single-link MLD association with no further link. The
connection's `Connection::mlo_report()` (AP MLD, association link id, the
association link plus every requested further link: accepted ones with the
chandef from their negotiated native PHY — legacy 20_NOHT, else
20/40/80/160 around the negotiated centre, unpunctured — rejected ones with
their per-STA status, UNSPECIFIED_FAILURE when absent) is captured on
success and served by `mlo_connection()` only while the association link's
BSSID is the published carrier; every association and roam attempt clears
it. Roaming stays single-link and is reported without MLO links.
Cases: `smoke_nl80211_mlo_wiphy_connect_and_link_reporting`
(`wireless/src/nl80211/mlo_surface_tests.rs`) and
`smoke_iwl_mld_mlo_report_and_link_chandef` (connection_tests.rs).

Documented gaps (not part of the `mlo` row's public surface): 6GHz further
links, BT-coex, low-latency classification, CSA on links,
per-link station statistics (STA_DUMP_LINK_STATS), MLO roaming and
userspace-MLME `ASSOCIATE` with `NL80211_ATTR_MLO_LINKS` (this device is
SME-offload only, so it has no ASSOCIATE path; Linux's CONNECT likewise never
takes MLO_LINKS).


### 3.67 Complete native6GHz discovery, refinement and live TPE (software-validated)

**Actual channel and source facts.** NVMv4 has110 records, including59
6GHz entries through233. NVMv5 has115 records, including64 through253;
its response count and every raw VALID/VLP/AFC/width bit remain authoritative.
The native bitmap retains bit63 without extending a shorter response. Shared
channel/frequency, HE/EHT geometry and RNR/scan planning use Linux's
253/7215MHz generic bound. This creates no regulatory or hardware grant:
actual NVM, correlated MCC and every overlapping signed-host rule must
permit every occupied20MHz constituent and the selected AP client type.
An older v4 profile, shorter v5 count or host rule ending7125MHz cannot
acquire the UNII-9 tail. Channel2/5935MHz has no native NVM entry here.
MVM still requires its actual band-in-RX API59 before6GHz I/O. Hidden6GHz
probe support is the separate TLV capability59, not that equal-numbered API;
TPC and fixed-antenna probe behavior retain their actual capabilities too.
Restart metadata matching includes these used source facts.

**Regular and periodic discovery.** Regular scans retain distinct terminal
legacy/6GHz UMAC14..18 jobs. Copied, CRC/band-qualified legacy beacons feed
shared RNR planning before the requested SSID result filter; they confer no
RF authority. The native6GHz job carries the actual eight-short-SSID and
sixteen-BSSID tables, per-channel short/BSSID maps, PSC-no-listen and
unsolicited-response facts, versioned band/PSD fields and source-qualified
hidden direct SSIDs. The6GHz probe segment contains OFDM, actual local
HE/HE6-band and admitted EHT capabilities; unsupported legacy PHY overrides
and malformed/oversized extra IEs are refused. Before any active probe,
actual NVM HE/VALID, current MCC ACTIVE/non-radar and signed-host permission
are intersected and a native SET_DEVICE power ceiling is acknowledged.
PSC channels without targets retain listen behavior; non-PSC targetless or
unauthorized channels remain passive. RNR PSD-128 means unknown in that
scan field, independently of occupied TPE PSD-128 prohibition.

Periodic operation follows Linux's literal native contract: remove non-PSC
6GHz channels, keep surviving6GHz channels passive, and allow probes only
on separately permitted legacy records. The retained UID/request/caller,
source/policy and terminal-abort owner stores typed bands, including
associated MLD home-link operation. Copied BSS/cache/publication entries
keep frequency identity, so same-BSSID/channel-number2.4/6GHz results never
replace each other. A6GHz copy needs the actual retained band-in-RX source;
a numeric alias cannot become a candidate or data/key/reorder owner. Every
stop, dropped caller, stale epoch and uncertain DMA receipt uses the
existing autonomous-scan retirement path.

**Association refinement.** Original beacon HE/EHT/AP-type facts and latest
beacon TPE are retained separately from the station's response-refined
plan. Responses must supply actual HE capability/operation and may narrow
HE/EHT width and directional maps within the original offer. Optional
missing HE6-band/EHT-operation elements inherit the retained beacon;
original mandatory selectors and single-link MLD/EHT requirements remain.
Native HE TX maps intersect each matching original AP RX width slot, and
STBC/LDPC, SMPS, MPDU spacing and aggregation cannot gain an unoffered
permission. EHT keeps the original directional RX-map bound too. The final
native PHY/LINK/STA/MAC/TLC and full constituent NVM/MCC/host span are
revalidated before keys/port publication. Linux does not repeat TPE in an
association response: retained beacon TPE is rearranged for the actual new
span, and a fresh AP_TX_POWER_CONSTRAINTS receipt precedes its use.

**Live replacement and publication.** A same-operation beacon can replace
TPE, including a missing TPE's default127 limits. Requested, applied and
inflight AP constraints are distinct. No changed constraint becomes applied
until the exact native command receipt is empty/successful and the current
source/policy fence is invoked. Newer queued constraints survive a held
receipt and are resolved again before TX. A dropped owner leaves uncertain
receipt state sticky; source/policy loss, invalid/prohibiting PSD, changed
AP type/PHY/channel or an ambiguous receipt stops the transport and retains
uncertain DMA. Changed AP type requires reassociation, matching Linux's
association/reset ownership rather than inventing live type-switch rights.

Both actual descriptor/doorbell publication boundaries inspect the complete
copied notification queue. A valid pending TPE returns an internal retry
before publication; ordinary and A-MSDU IPC frames remain owned, and retained
maintenance resolves the new receipt. Async TX also resolves a new receipt
when its native queue-credit poll copied the changed beacon. Queued changes
beyond Device's64-record processing budget cannot escape either boundary.
There is no hot-path firmware instrumentation or implicit receive/key epoch
refresh.

**Evidence.** Five native/source cases cover literal
UMAC14..18 tables/probe segments and API59-versus-capability59 negatives;
real PSC and copied-RNR discovery plus host/MCC/NVM probe refusals; mixed
periodic typed results and native UID stop on idle/associated owners;
Sc/API89/Bz responses omitting TPE; live LPI/SP/VLP tightening, relaxation
and removal; and actual EHT320-to80 response narrowing with retained N/K TPE,
missing optional response elements, current power receipts and protected DHCP.
The20/320 cases also require no DATA before a held new TPE receipt
and actual ordinary/aggregate/credit-wait DATA afterward; source loss,
current MCC withdrawal, prohibited PSD and dropped/uncertain native owners
remain negative assertions. Existing NVM bounds prove v4 versus v5 count,
actual bit63 and same-number band identities.

Primary source pin: Linux7.3-rc7 `iwl-nvm-parse.{c,h}`,
`mld/{scan,power}.c`, `mvm/scan.c`, `fw/{file.h,api/{scan,power}.h}`,
`net/wireless/{util,scan}.c` and `net/mac80211/{mlme,util}.c`; exact hashes
and contracts are retained in the immutable implementation evidence.
The admitted single-link6GHz source contract is complete independently of
the multiple-active-link `mlo` scope (§3.66); a 6GHz further link is
§3.163.

### 3.68 Native AP common owner and Sc/Bz/API89 adapters (software-validated)

The AP common owner admits the actual retained Sc/Bz core103
MAC3/LINK8/STA2/PHY6/beacon14/TLC6 profile and the independently selected
API89 MAC2/LINK2/STA1/PHY4/beacon13/TLC4 profile. API89's omitted STA command
record uses its source-qualified fixed v1 consumer; presence of a newer enum
or a generic VHT/HE SKU bit grants no role. Only a valid retained NVM channel
and a fresh current native MCC ACTIVE/non-radar permission plus signed host
permission admit initial radiation. This is the Linux LAR contract; no
unrelated board-data prerequisite or initial NVM NO_IR override is invented.
The bounded profile is ordinary single-BSS legacy20 AP on2.4/5GHz, with up
to8 actual peers, native firmware power-save/TIM/UAPSD ownership, Open or
CCMP128 userspace-SME security and optional/required CMAC128 PMF. Unsupported
HT/VHT/HE/EHT,6GHz AP, DFS/CSA, multiple-BSSID, discovery/TWT/FTM and other
optional services stay unadvertised and explicit unsupported inputs refuse.

AP mode has a separate nonzero generation and may change only while down and
idle. START replaces the actual inactive default station MAC/LINK rather
than relabeling a live association. It requires native PHY/link/power, two
distinct internal stations and queues, an all-owned-RFH prefix and the actual
beacon-template receipt before carrier. Firmware MAC typeGO also means an
ordinary AP. Multicast DATA uses native station0/typeMCAST/TID0; broadcast
management uses station1/typeBCAST/MFP/TID15; each peer owns a separate
station id, four actual AC queues, management queue, AID, TLC and port state.
Beacon13 TIM length is the4-byte body; beacon14's same word is BTWT offset0.
These13/14 consumers cannot stop beaconing by sending a fabricated zero-byte
template, so the retained owner performs the actual physical transport stop.

The shared `ApEmissionAuthority` retains and invokes actual original
Admin/daemon/NetIface caps with weak exact socket/registration/admin-UP
provider receipts. All virtual interface/source and ACK/event callbacks run
outside native State/control locks. Final command, ordinary DATA and control
queue publication checks use concrete callback-free authority, actual
device/firmware/RF ownership and a driver-owned role lifetime. Each awaited
mutation has its own immutable request guard and cancellation flag as well
as the original START owner. Provider retirement wakes the retained pump;
its1ms fallback timer additionally re-invokes generic capability epochs.
Dropped API waiters retain native command/stop work. Non-emitting physical
RF reset/BME-off/stop uses the original still-current device authority after
the administrative/socket grant dies, retaining every uncertain allocation.

Userspace authentication/association management and EAPOL are independent
typed nl80211 paths; ordinary Ethernet cannot bypass that port. Native
CONTROL_PORT_FRAME additionally accepts RSN preauthentication0x88c7, as in
mac80211. It requires an authorized ordinary peer and normal BSS key policy;
the configured EAPOL no-encrypt exception does not apply. The individual TX
request retains its explicit encryption choice. `no_preauth` chooses only
the RX control-event versus netdev route; ordinary authorized preauth DATA
can still transmit. Incoming preauth retains normal authorization and crypto
checks before PN commitment or either delivery endpoint.
PTK/GTK/IGTK commands name the exact peer/multicast/broadcast station mask;
AP group keys permit native TX, and BIP uses the installed IGTK even though
its management header's Protected bit is clear. Plaintext control may precede
PTK installation; encrypted control and peer authorization require actual
key/default receipts. Default selection additionally requires the current
matching installed group owner and, for software BIP, its retained host key.
Deleting a group clears its selected/latest markers without erasing material
history or peer replay floors; a deleted index cannot regain default, peer
authorization or multicast/PMF emission through metadata alone. Same-key
retries never re-add material or reset nonce/replay state; retired/cross-role
material cannot restart PN. An actual peer authorization-bit transition
closes the native receive/copy epoch before STA/TLC waits and publishes the
new port state only after an all-owned-RFH prefix receipt. Preauthorization
DATA already in RFH is discarded without advancing replay; deauthorization
retires prepared copies and queued RX IPC frames. The API77 frontend replaces
both plain RX IPC endpoints on every native receive epoch change, as the
Sc/Bz frontend already does. These transitions retain the installed keys,
peer DATA/PMF replay floors and native key receipts. Cancellation or an
uncertain native receipt leaves capture closed and retained cleanup owns
physical stop and any unproved DMA. Adding an initially authorized Open
peer uses the same closed-prefix rule from absent/denied admission; its
native station/queues/TLC and receive-prefix receipts precede ordinary DATA.
Accepted native DEAUTH/DISASSOC separately advances a nonwrapping host DATA
denial generation. Ordinary copied DATA, ordinary preauth control events and
both RX IPC endpoints bind it in addition to their mandatory original
source, physical receive/copy and key proofs. DATA accumulated earlier in
the same drain is discarded, while the genuine typed management loss event
retains its original source/native proof and is still delivered. This host
generation grants no physical admission or replacement RX-prefix receipt.
Other peers and AP carrier remain current; reauthorizing the lost peer still
requires explicit SET with current keys/defaults and the actual RFH prefix.
Native loss retains DATA/PMF replay floors and installed key ownership. A
fresh PTK replacement preserves only the actual pre-mutation authorization
bit, so neither a native loss nor DEL_KEY can be undone through a stale
configured flag. Uncertain/cancelled native work remains closed and pinned.
Typed control and management events prepare their exact original socket
metadata and fixed source proof outside State. After all arbitrary source or
interface callbacks finish, publication re-invokes the original source/RF/key
and native receive/copy proof, plus DATA denial for ordinary preauth. Final
delivery then uses callback-free original source/receiver checks. A callback
cannot accept native peer loss or perform a real receive-prefix transition
and still publish an older prepared event. Management retains physical proof
without acquiring ordinary-DATA authorization requirements.
Per-peer data
and PMF replay admission requires original physical STA/band/channel/copy
epoch plus native integrity before any counter or delivery changes. Source-
fenced typed management/control events leave State before callbacks.

Peer/key retirement validates the actual TXPATH_FLUSHv2 STA, every queue/TID,
and complete read-before/read-after prefix before reclaiming any DMA. An
empty ACK, omitted live queue, duplicate/wrong queue or impossible prefix is
not terminal ownership. Later queue/STA removal and all-owned receive fencing
precede publication of replacement state. Source loss or uncertain receipts
close ports and drive physical stop while allocations remain retained.

Four native registrations cover Sc/API89/Bz beacon,
multi-peer queue/TLC and stop receipts; secure control ports, exact native
key roles, invalid STA/band/integrity, replay, idempotent PTK retry and BIP;
active source/cap/DOWN-up revocation and malformed flush/DMA retention; and
held beacon cancellation/source closure with no carrier before its receipt.
The existing secure public case additionally leaves real RFH preauth DATA
queued across authorization without a preflush, proves same-PN acceptance
only after current authorization, and checks deauthorization against copied
DATA/IPC and retained replay/key ownership. The original API77 native case
exercises the same RFH-prefix, copied-publication and plain-IPC boundaries.
The existing Sc/API89/Bz Open case additionally holds the actual peer TLC
receipt after native STA/queue creation, leaves valid-STA DATA queued before
host authorization without a preflush, refuses that prefix, then admits
fresh DATA.
The existing secure and original API77 cases also queue protected loss after
already copied DATA and within a DATA drain, prove stale DATA/IPC/preauth
denial with a real management event and current carrier, then require fresh
reauthorization/RFH prefix without resetting DATA or PMF replay. The secure
case additionally checks that PTK replacement after loss or DEL_KEY does not
restore authorization through saved metadata. The original API77 AP proof
bundle uses fallible immutable indirection; allocation failure returns to
the retained stop/deny path.
The existing secure public case additionally reenters the actual native pump
from a late source callback to accept protected peer loss while preauth is
prepared, and performs a real public SET/RFH transition while management is
prepared. Both stale events refuse after callbacks; the genuine loss event,
current carrier and fresh management after DATA denial remain observable.
The shared guard has separate actual-cap/provider/socket cases. The
Gen2/API77 continuation under this same retained owner is described in
§§3.70–3.71. P2P GO/discovery (§§3.72–3.79) and multiple-active-link MLO
(§3.66) are separate rows; this ordinary AP owner does not claim those roles.

Primary sources: Linux7.3-rc7 iwlwifi `mld/{ap,iface,link,sta,key,tx}.c`,
`mvm/{mac-ctxt,sta,tx}.c`, `fw/api/{mac-cfg,mac,sta,tx,datapath}.h` and
`iwl-nvm-parse.{c,h}`, with installed Sc/Bz c103 and So/GF API89 command
inventories. Exact source and firmware hashes are retained with the AP plan.

### 3.69 Early AP group-key staging and original-source promotion

Following Linux `mld/ap.c` and `mvm/mac80211.c`, pre-START group-key and
default-choice ACKs accept zeroizing software staging only. They create no
installed firmware key, native default, controlled port or emission owner.
Only bounded group CCMP/CMAC records are staged; pairwise/foreign peer,
invalid cipher/index/RSC and absent default-key inputs refuse without I/O.
Each key and default choice retains its original exact event/source authority
and concrete role lifetime. Mode replacement clears secrets, and the AP pump
prunes closed/revoked sources outside native State; a namespace/port successor
cannot recapture an expired original endpoint.

START validates staging against its actual beacon security plan and captures
current callback-free guards from every original accepted key/default source
outside State. Its immutable request fence retains all those real capability/
provider proofs plus the START source and cancellation flag through native
preparation, key receipts, default promotion and carrier publication. Internal
multicast/broadcast stations and all-owned-RX fencing precede actual key ADD;
selected defaults are installed last in their cipher class before any TX, so
no old key needs a PN-resetting re-add to select it. The beacon template is
published only after those receipts. Staged default flags alone never select
a native key. Failed, dropped or revoked promotion performs the retained
non-emitting physical stop without releasing uncertain DMA.

Source watches use the retained physical pump's stable waker, rather than
accumulating one historical waker per short netlink request. Watch exhaustion
refuses new native work. The existing AP timer also covers capability-epoch
revocation and pre-START staging cleanup. A fifth native case proves
no key/carrier authority from metadata, no beacon before held key receipts,
separate START versus original-key sources, original-key source closure and
mode-ABA erasure. The connected Gen2/API77 frontend is described in §3.71.

### 3.70 API77 AP consumer and software-BIP continuation

The retained API77 boot owner records an optional closed AP command consumer
after its actual correlated NVM response. These facts alone do not enable
START: §3.71 connects the original MvmDevice/BootOwner, current MCC/host proof
and separately qualified AP power owner. A MAC/LINK enum, command table or
copied ready bit alone grants no emission.

The consumer requires actual MLD-MAC capability110, STA_TYPE API30, MAC1,
absent/UNKNOWN/default-v1 LINK, legacy PHY1/2, ADD_STA12/status2, REMOVE_STA2,
TLC4, SEC_KEY1, beacon13, TVQM3/response2, TXPATH_FLUSH2/response1, TX9 with
its real response6..8, rates-v2 notification3 and RX notification4. Actual
legacy NVM channel and chain values select the 36/40-byte PHY body, optional
explicit-v2 RLC and the48-byte receive envelope. Peer ADD/modify is tracked
only after the exact four-byte low8=ADD_STA_SUCCESS reply. Unknown native
PHY fields, station/AID/UAPSD identities and failed status never become
peer ownership. Original Sc/Bz/API89 consumers keep their own ABI paths.

`iwlwifi::gen2_ap_transmit_power_request()` returns the original retained
PCI/MAC/RF, NVM chains, firmware image and platform SMBIOS binding for a
separate signed NIPW tag7 program, named
`mvm-api77-legacy20-ap-power-v7`. Its hash domain explicitly covers legacy20
autonomous beacon/TIM, two internal stations, eight clients, four ACs,
SME/control and CCMP/PMF. Existing tag1 station or tag6 active-probe records
cannot substitute. This query provides metadata only, not measured limits,
a board prerequisite inferred from an enum, or any RF grant.

The installed CC API77 image reports SEC_KEY1 but lacks BIGTK_TX
capability109. Linux `mvm/mac80211.c` therefore declines AP group CMAC
offload. The common AP key owner has an explicit host software-BIP branch
for that actual consumer: a zeroizing CMAC key and monotonically reserved
48-bit IPN follow the same original request, exact flush/RX-prefix and
default-choice ownership. It never fabricates a firmware IGTK ACK. Group
robust management uses real MMIE/CMAC with physical management addresses,
clear Protected FC and native ENCRYPT_DIS; unicast PMF retains its actual
PTK/firmware encryption path. A failed send burns its reserved IPN and
exhaustion refuses before mutation. Key-material history and same-key
idempotence remain under the common retained owner. Optional beacon/BIGTK
protection is unadvertised.

Two additional cases inspect actual API77 TFH ADD/modify/remove
status, literal PHY and native48 RX bytes, missing source API/capability and
unknown-field refusal, plus genuine software CMAC/MMIE, tamper/replay, exact
physical source and nonwrapping IPN. Applicable Gen2 AP power receipts and
the full retained frontend role/SME/data/cleanup are described in §3.71.

### 3.71 Original API77 AP frontend and current qualified power (software-validated)

The original MvmDevice and BootOwner implement the same retained ordinary-AP
role, userspace SME/control port, peer/key/data and cleanup contract as the
Sc/Bz/API89 owner. No proxy interface or duplicate same-name radio is created.
AP capability requires the complete closed §3.70 adapter plus actual reduced
v5 power and retained NVM permissions. Unsupported metadata leaves station
boot available while AP remains unadvertised. This AP scope is legacy20 on
actual admitted 2.4/5GHz channels, eight clients and four ACs; optional AP
HT/VHT/HE/EHT, 6GHz, DFS/CSA, multiple BSSID and beacon protection remain
unadvertised. P2P (§§3.75–3.79) and multiple active MLO links (§3.66) are
independent rows.

START loads the separately signed tag7 source through the existing actual
trusted loader outside native State. It recomputes the original PCI/MAC/RF,
firmware, NVM-chain and platform binding before I/O. A fixed concrete cap
fence retains that source and the planned conducted ceiling. Fresh actual
MVM MCC replies retain their own v3/v4/v8 layouts and raw channel flags:
VALID, ACTIVE and20MHz are required; without LAR, the actual NVM IBSS flag
is also required. RADAR, host NO_IR/DFS, country replacement, missing records
and tightened host/qualified ceilings refuse. No MVM flag is relabelled as
an Sc channel permission. A native CHUB/MCC change invalidates every copied
RF proof and requires a new retained owner.

Actual inactive MAC/link defaults precede the common GO MAC, inactive link
and native36/40-byte PHY. Native SET_CHAINS SAR plus SET_LINK v5 empty
receipts must both complete before the active link, internal stations,
all-owned RX prefix, early key promotion and beacon publication. Planned
power and staged defaults are distinct from those native receipts. The
zeroizing qualification owner stays with Session; cap and current host
ceilings are rechecked at every command, credit wait, packet and copied
delivery boundary. API77 all-owned RX uses the actual MVM sync1 marker and
48-byte MPDU layout, including saved management-prefix checks.

The original typed role, socket/Admin/daemon/NetIface source receipts and
per-request guards remain callback-free under State. Full callbacks execute
outside State. Retained Work owns command/stop progress after waiter drop;
provider retirement wakes the physical pump and its1ms timer also checks
capability epochs. Source/policy loss closes DATA immediately and schedules
non-emitting physical stop, including failures observed by copied IPC/stack
publication. Publication-generation exhaustion also drives physical stop.
The dead START guard cannot deny cleanup under still-current device authority;
uncertain DMA stays retained. STOP/recovery never reuses installed peer/key
or receive-epoch authority.

Two original-netdev registrations cover actual raw LAR MCC
without a fabricated IBSS requirement, distinct AP qualification, native
beacon/STA/TLC/TVQM/SEC receipts, authorization/default ownership, bridged
FromDS A3, native48 receive identity before same-PN admission, software-BIP
CMAC on the exact broadcast queue, native flush/peer retirement and STOP.
Held SET_LINK cases cover socket/provider closure, signed-power revocation,
host tightening, DOWN-up, native MCC notification and waiter cancellation;
missing ACTIVE and actual radar flags refuse before beacon emission. RAM
fixtures author MMIO identities and SMBIOS structures through the actual
parsers, restore boot SMBIOS after their retained owner dies and create no
physical calibration grant.

### 3.72 Factual firmware station/link resource counts

The executable metadata decoder retains optional `FirmwareApi::num_stations`
and `num_links` from actual TLV0x100/0x101 (`IWL_UCODE_TLV_CONST_BASE` plus0/1).
Linux7.3-rc7 `fw/file.h`, `fw/api/mac.h`, `fw/api/mac-cfg.h` and `iwl-drv.c`
define four-byte little-endian counts, at most16 stations and four firmware
links (IDs0..3). Malformed lengths, duplicate counts and values above those
maxima reject the image. Zero remains `Some(0)`; omitted TLVs remain `None`.
Existing protocol admission for images lacking these optional facts is
unchanged. Optional native P2P operations require their needed factual slots
before I/O, independently of the command table, SKU or a32-bit station mask.

All four installed admitted Sc/Bz core103 images report15 stations/four
links. The installed API77/API89 inventory also includes14-station images,
so a native consumer derives a reserved AUX slot from the validated actual
count and keeps original station0/FW-link0 reserved; a fixed AUX31 slot is
never assumed. These metadata facts alone create no control WDEV, native
MAC/link/AUX receipt, PHY/ROC grant or RF permission; the P2P owners are
§§3.73–3.79.

A loader fixture covers absent counts, the actual15/4 and
14/4 shapes, maximum and zero values, malformed/overflow extents and duplicate
replacement (including a factual zero), while retaining unrelated executable
API facts.

### 3.73 Native P2P control-device owner (bounded implementation)

The Sc/Bz core103 continuation creates one actual control-only DEVICE10
through the source-bound NEW/DEL frontend. The physical publication retains
the original registration Grant and returned parent Write receipt. Child
registration invokes those exact capabilities, records the typed parent-child
relationship and retains the newly delegated child Admin on the actual
creating socket. It has an immutable namespace and distinct physical local
MAC, real control WDEV, no IFINDEX, no Ethernet frame endpoints and no invented
administrative-UP state. NEW may run while the physical parent is DOWN.
This owner advertises only DEVICE10; GO9 and CLIENT8 belong to the physical
netdev (§§3.76–3.77).

START retains the original child/source/role proof and installs actual MAC1
type6/filter2 and inactive FW-link1 contexts. Admission requires the loaded
MAC3/LINK8/ROCv6/notification1/TX10-or11/TVQM3/flush2 contracts, factual station
and link counts and API59-qualified RFH band identity. Original station0 and
FW-link0 stay reserved. AUX uses its dedicated sixteen-byte command and the
last factual station (15 slots yields14), with actual TID16 TVQM allocation.
Metadata versions and counts alone cannot authorize any of these operations.

The bounded native radio scope is idle-primary, non-radar 2.4/5GHz legacy20,
excluding channel14 and6GHz. ROC requires current actual NVM/MCC/host ACTIVE
permission, a current retained power program, applicable platform SAR and an
acknowledged device-wide power ceiling before ROCv6 publication. AUX ROC has
no serving-link power owner: SET_DEVICE conservatively bounds this idle radio
instead of targeting station0 with SET_LINK. Linux's actual ROCv6 activity1/3
and floor-TU duration contracts are retained. A correlated command ACK cannot
open the grant; only the matching successful native START may do so. The
grant's bounded native interval, original source and actual copied END/stop
state are checked at final queue publication, including credit waits.
Both native TX boundaries additionally consume the already-completed fallback
RFH prefix in a bounded attempt and recheck the original FRAME grant after
each batch. END beyond one64-descriptor receive budget cannot authorize a
later TX. A continuously moving prefix refuses publication. Native
cases count posted TFH attempts before peer validation, so peer rejection
cannot hide a host submission after an already-queued END.

REGISTER_FRAME retains its original control source without granting RF.
Copied management requires fallback0, original band/channel/FW-link1, physical
node identity and a grant captured before the actual RFH drain. START in that
same drain cannot admit an older copy. Full event preparation and socket
callbacks run outside native State and Work locks; current source, policy and
the exact copy/grant epoch are checked again afterward. FRAME supports only
unprotected probe requests and action frames, actual AUX/TID16 OFDM6/no-CCK
TX and native ACK status. Protected frames require a separate peer/key role
and refuse. A private management ROC retains native cleanup without emitting
public READY/EXPIRED for its FRAME cookie.

The physical worker retains every native Future after waiter cancellation.
Provider watches use its single stable pump waker, with a bounded timer for
generic capability revocation. STOP/source loss closes TX/copy epochs before
synchronous REMOVE, all-owned RFH prefix synchronization, actual station flush,
exact TVQM removal and AUX retirement. LINK/MAC removal precedes a terminal
DEL receipt; the original mode generation stays unchanged through its final
checked ACK. Non-emitting cleanup uses current device authority after the
emitting source dies. Ambiguous queue allocation/removal uses the existing
physical reset/BME-off owner and retains uncertain DMA. Retired request/sink
owners leave State and Work before their final destruction. Parent scan,
association, AP and periodic-scan admission cannot share this active owner.

Five fixtures cover literal ROC/disjoint SESSION codecs and
actual Sc/Bz posted-ring conversations: typed child creation, native START,
ROC, filtered management copies, real ACK/failure, terminal STOP/DEL, missing
START despite ACK, dropped waiters, wrong raw bands/links, reentrant source
retirement, protected-frame rejection, original parent-role exclusion and
host NO_IR. §§3.74–3.75 supply the disjoint API89/API77 SESSION adapters,
§3.76 the bounded native GO9/NoA/group-PN owner and §§3.77–3.79 the CLIENT8
owners and GO CTWindow/OPPPS setters.

### 3.74 API89 P2P SESSION2 physical adapter

The API89 Ty/So/Ma continuation reuses the exact original registered parent,
actual DEVICE10 child, retained physical worker and callback-free request/copy
fences from §3.73. Admission selects the loaded MAC2/LINK2/PHY4/RLC2/TX10,
SESSION2/notification3 and capability54 contracts, factual station/link counts
and actual API59 band-in-RFH support. API89 ROCv3 is Linux's hotspot path; it
is never substituted for a P2P AUX grant. The disjoint API77 SESSION1 adapter
is described in §3.75. GO9 is §3.76 and CLIENT8 §§3.77–3.79.

START creates actual MAC1/type6 and inactive FW-link1. Before each SESSION2
ADD, current raw NVM/MCC/host ACTIVE permission, platform SAR and the actual
acknowledged SET_DEVICE ceiling precede PHY1 publication. Device retains the
original raw NVM RX antenna bitmap as well as TX antennas and checks both on
recovery. RLC2 targets that actual PHY1 with its own valid-chain mask and
active/idle counts; an earlier PHY0 receiver receipt is insufficient. The
LINK1 command first binds PHY1 while inactive, then acknowledges ACTIVE and
legacy OFDM rates before the BCAST_MGMT station and TVQM TID16 queue. A possibly
published inactive binding is retained for cleanup even if its ACK fails the
final source check. Native station0, MAC0, FW-link0 and PHY0 remain reserved.

The broadcast station uses both all-FF peer addresses, actual FW-link1 and
only the loaded capability109 MFP flag. Its slot is the last factual station
(14 slots yields13; 15 yields14), independently of the AUX ABI. The actual
SESSION2 selector is active firmware-link1 and configuration2 for discovery
or3 for negotiation; it carries no channel. Native PHY/link receipts supply
that separate legacy20 geometry. Management TX uses the actual API89 rate-v2
OFDM6 PLCP13 and one actual TX antenna; Sc/Bz retain their rate-v3 encoding.

Only matching native SESSION START opens the finite grant. Exact native END
or failed START closes it and retires the session without sending a redundant
REMOVE; explicit cancellation first acknowledges the original link/config
REMOVE. Both paths close TX/copy epochs, synchronize every owned RFH prefix,
flush and remove the exact queue and BCAST station, acknowledge LINK1 inactive
and unbound, then remove PHY1. STOP subsequently removes LINK1/MAC1. A stale
copy from an END drain cannot become a later same-configuration grant. Source
loss and dropped waiters retain this cleanup, and ambiguous native ownership
uses the existing physical reset/BME-off path without releasing uncertain DMA.

Two fixtures extend the five §3.73 registrations.
Actual Ty, CDB So and Ma conversations assert separate PHY1/RLC2, binding/active
ordering, broadcast fields/counts, TID16, SESSION selectors, original-copy RX,
native TX, explicit STOP and natural END followed by fresh grant reuse. Held
PHY/RLC/LINK/SESSION receipts cover original source loss and waiter cancellation
without READY, data publication or copied-event transfer. §3.75 supplies the
separate API77 adapter.

### 3.75 API77 P2P SESSION1 original-device continuation

The API77 continuation parents the common actual DEVICE10 child from the
original `MvmDevice`. Physical publication retains its actual registration
Grant and returned parent Write receipt before any arbitrary callback. A
private concrete parent enum dispatches only to admitted Device/MvmDevice
owners; no proxy netdev, invented IFINDEX/UP state, extra grant or unknown
provider is introduced. Original parent/admin/daemon/socket/child capabilities
and exact registration/role epochs remain independently current. GO9/NoA is
§3.76; CLIENT8 and the CTWindow/OPPPS setters are §§3.77–3.79.

Admission retains actual capability54, MAC1/LINK1/SESSION1/notification2,
legacy PHY1-or2/ADD_STA12/REMOVE_STA2/TX9/RX4/TVQM3/flush2 and sync1 facts,
factual station/link counts and the original correlated NVM RX/TX antenna
masks. Original station0/MAC0/FW-link0/PHY0 remain reserved. A separate PHY1
uses the actual capability48 channel-field extent and applicable per-PHY
RLC2; firmware-offloaded RLC is not synthesized. Inactive LINK1 binding and
ACTIVE/rates receipts precede the actual legacy BCAST_MGMT ADD_STA and TID16
queue. ADD_STA v12's `mac_id_n_color` remains MAC1/color0 for BCAST_MGMT; only
AUX_ACTIVITY has Linux's LMAC overload. The station is the last factual slot,
with all-FF address and no invented legacy station MFP flag.

SESSION1 explicitly selects MAC1, independently of its separate FW-link1
binding. Qu48/API4's raw band and low MAC nibble must match that physical
owner before management delivery; neither becomes an MLD FW-link or AP
spec-link identity. Native START alone opens the finite grant. Native
END/failure or explicit original MAC/config REMOVE closes it, followed by
all-owned RFH EMPTY/sync1 prefix retirement, actual station flush and exact
TVQM/BCAST removal, then LINK inactive/unbound, PHY1 removal and final
LINK1/MAC1 removal. Ordinary ownerless Qu station/BAID synchronization keeps
its refusal; only the retained closing SESSION1 adapter may retire its own
physical prefix after emitting authority dies.

`gen2_p2p_transmit_power_request(own, frequency_mhz)` returns the exact native
radio/platform, proposed control MAC and legacy20 channel binding for the
separate NIPW tag8 program. The base hash retains actual PCI/subsystem/RF,
NVM antennas, firmware and SMBIOS identity; the child MAC and channel further
bind that hash and asset name. Tag1 station, tag6 scan and tag7 AP records
cannot authorize DEVICE emission. The existing signed record supplies actual
per-chain limits, conducted ceiling and antenna gain. Current raw NVM/MCC
VALID/ACTIVE/20MHz/non-radar facts and host initiation/power policy remain
independent. NonLAR additionally retains Linux's IBSS-to-NO_IR mapping; a
correlated LAR MCC does not invent an IBSS requirement. Actual acknowledged
SET_CHAINS then SET_DEVICE v5 precede PHY/session emission. The signed record
and current host ceiling stay bound at every native send/credit boundary.

Power loading and full source/socket callbacks run outside both State and
the native Work slot. The retained native future reconstructs the exact
original child/channel binding after the load; an expired endpoint is never
recaptured as a fresh source. Private parent dispatch boxes each native
future in a separate constructor so the control worker retains only its
owned future pointer and original proof. Normal station/AP/scan work cannot
share the active physical DEVICE owner. Native Source/FRAME publication
uses the bounded completed-RX-prefix fence from §3.73 on every adapter.

System suspend requests retained child retirement before transport stop. It
retires the old private role lifetime, wakes/drives an in-flight wait, and
keeps non-emitting STOP/reset work with the physical worker after a borrowed
PM future is dropped. A fresh private role lifetime appears only after
terminal native retirement; old filter requests and copied publications
remain retired. Original socket/admin/capability proofs are still required
for another START. Ambiguous native ownership retains DMA and denies reuse.

Two additional native registrations use the actual API77 physical
publication and control WDEV: source-qualified MAC/PHY/LINK/BCAST/TID16 and
SESSION1 receipts, Qu48 raw-MAC rejection, real TX9/OFDM6 status, actual
parent-AP exclusion, terminal STOP/DEL and suspend closure. A held actual
SET_DEVICE receipt plus original source loss and a dropped ROC waiter cannot
produce SESSION, TX, READY or management delivery. RAM fixtures author native
identity/SMBIOS through the existing parsers, create no physical qualification
and retain uncertain model ownership on failure.


### 3.76 Bounded native P2P GO9 and exact group transmit sequence

The actual original netdev may select GO9 while administratively DOWN and
without an active station, AP, scheduled scan or DEVICE activity. Existing
AP3 and ordinary station identities retain their source/epoch contracts.
The source-qualified AP consumer plus the actual fixed/v1 NoA notification
consumer admits the GO subset; a firmware GO8 enum alone does not.
Advertisement includes9 only for that implemented native owner. §3.77 adds
the separate actual CLIENT8 association/data owner. The independent DEVICE10
subset is still qualified by its own actual ROC/SESSION/resource facts. One
active physical data role is supported; this owner creates no proxy netdev or
simultaneous GO/STA.
GO remains a protected legacy20 group, with no CCK rates and no advertised
HT/VHT/HE/EHT,6GHz,DFS/CSA or extra autonomous services in this role.

START validates the actual P2P capability/GO bit and Device-ID in the beacon,
and corresponding Device-Info in a supplied probe template, including bounded
fragmented vendor attributes. The P2P Device Address may differ from the
physical interface MAC; it never aliases native MAC0, FW-link0, physical
station/key identities or DATA AAD. Current actual NVM/MCC ACTIVE/non-radar
permissions, host initiation/power and NO_P2P prohibitions precede emission.
The native GO software program retains a distinct own-MAC/P2P-Device-ID/
channel/OFDM/NoA/host-group-crypto binding through every publication. Old AP
proofs, cached channel numbers and enum/API discovery supply no GO authority.

API77 additionally requires a distinct signed NIPW tag9 record. The
`gen2_go_transmit_power_request(device_address, frequency_mhz)` metadata API
retains original PCI/subsystem/RF, firmware, NVM antenna and SMBIOS facts,
then binds the actual physical MAC, proposed P2P Device Address, channel and
exact GO/NoA/host-CCMP/CMAC program. Tag7 ordinary-AP and tag8 DEVICE records
cannot qualify it. The loader runs outside State and Work; native preparation
reconstructs the same binding and checks the original current record/caps.
Current chain/device power receipts and the supplied measured limits remain
mandatory. Metadata produces no measurement, key, role or RF grant.

After old MAC removal and a real closed all-owned-RFH prefix, preparation
installs a fresh observational GO capture before publishing the new MAC ADD.
Hardware retains that exact original object before draining RFH, so a native
NoA copied before the MAC ADD acknowledgement is preserved. It grants no
emission permission until complete MAC/PHY/link/internal-station preparation
opens that same receive generation and marks the capture ready. Only a
fallback0 PROBE_RESPONSE_DATA(03:fc) receipt naming physical MAC0 may replace
its NoA; wrong MAC/ring copies never qualify. Notification version
comes from the notification byte: core103 records99/1, while Linux MVM's
fixed44-byte RX handler consumes v1 even when the older image omits its TLV.
Unknown99 follows Linux's caller-provided v1 fallback. Both local Linux7.3-rc4
and rc7 retain this layout. One/two actual descriptors are copied without the
native alignment byte. A fresh START clears predecessor NoA. This control
capture is independent of transient DATA/key receive epochs, so a peer/key
prefix change cannot discard the still-current GO's scheduling receipt.

The final ordinary and asynchronous AP send boundaries retain the original
GO proof, bounded-drain the already-completed fallback prefix after any
TX-credit wait, and then project a probe response. A moving prefix refuses
publication. The physical header and validated protocol identity stay bound;
host-supplied NoA attributes are removed and only the current native receipt
is appended. A native clear removes the old NoA. Other management/DATA bytes
keep their existing format. Actual DIRECT- wildcard P2P requests may use the
configured probe template, with Device-ID filtering; source callbacks run
after native locks are released. No host NoA bytes authorize a native schedule.

Actual GO9 opts the two public native management directions in. FRAME and
REGISTER_FRAME accept real IFINDEX and matching IFINDEX/WDEV forms, including
NO_CCK FRAME. The original reserved Radio request is checked as GO9/UP with
equal AP/radio generation and viewed by the existing AP owner without source
rebinding; both frontends share their actual control serialization gate.
Original source/role/registration, native queue/NoA/OFDM and final reply/copy
checks remain in that retained owner. Unreserved views refuse.

GO's installed GTK uses host CCMP and its IGTK uses host CMAC, preserving the
actual native peer/port, native flush/RFH transition and key-history owner.
No firmware group-key receipt is invented for these host keys. Native
transmission explicitly disables firmware encryption, carries genuine
protected CCMP or BIP bytes and retains the original physical queue/source.
Checksum-PARTIAL is completed in software before group encryption. Counters
reserve before publication and include consumed unsent PN/IPN; same-key
reinstall preserves/raises the existing floor and deletion erases the key
without allowing retired material to restart its nonce space.
The private host-group enqueue path borrows that actual mutable Session,
requires pointer identity with the hardware's original AP owner and its
exact MCAST/TID0 queue, and protects/posts inside the current source
invocation. Ordinary raw-protected enqueue remains refused. A different
current owner allocation or foreign queue cannot consume a GTK PN.
Gen2 netdev enqueue retains the admitted `TxMeta` on the actual Frame so
software checksum completion still precedes host GTK encryption; the
native on-air decrypt/checksum regression verifies that handoff.

In actual GO9, `supports_ap_key_sequence` and `key_sequence_ap_async` implement
the shared original-authority GET_KEY path for installed host GTK/IGTK.
The result contains the exact48-bit transmit counter and cipher, with no key
bytes or receive replay counter. Firmware-owned PTK sequence queries remain
unsupported. The native getter checks the original concrete provider receipt,
current device/firmware/power policy, role and exact installed key under State;
full source checks and reply delivery occur outside State. Deleted-key,
revoked/rebound source, DOWN/UP and role-generation changes cannot return an
old key's sequence. Ordinary AP3 keeps its existing getter opt-out.

Four native cases cover Sc,API89 Ty/SoCdb/Ma and Bz FM/WH plus the
original API77 owner: actual GO9/OFDM peer/key/data flow, repeated receive PN,
initial NoA before the MAC ADD acknowledgement, more-than64 completed RFH
records before an update, foreign-MAC/clear and host-NoA rejection, adjacent
NO_P2P boundaries versus a true1MHz overlap, exact consumed-unsent GTK/IGTK
counters, real independent
CCMP/CMAC verification, UDP checksum completion, actual deferred GET_KEY with
no key bytes, deleted/replaced-key floors and current source/NO_P2P refusal.
Both native ABI paths exercise raw FRAME/REGISTER with NO_CCK and original
IFINDEX-only/matching-WDEV selectors, plus unreserved-view denial.
The API77 cases also reject the old tag7 record before native promotion.
CLIENT ownership is §3.77. Admitted MAC_CONFIG1/2/3 have no GO PS producer in
the pinned Linux path, and legacy MAC_CONTEXT GO fields may not be
transplanted into a new-MAC adapter; GO CTWindow/OPPPS setters therefore use
the beacon-template NoA attribute (§3.79).


### 3.77 Native P2P CLIENT8 station7 and peer CTWindow owner

The original physical netdev may select CLIENT8 only while administratively
DOWN with no actual active data role, scan, AP or DEVICE work. Its native
consumer is a distinct MAC0 P2P-STA7, not a software type alias for BSS-STA5.
All admitted Sc/Bz/API89 and original API77 consumers use protected legacy20
OFDM here; richer ordinary-station PHY modes, six-GHz, roaming and concurrent
data roles are not advertised by this client owner. The existing actual
station authentication, RSNA/PMF, key/PN/reorder, port and IPC retirement
owners remain responsible for security and data. The independent DEVICE10
retains negotiation/discovery on its own original control-WDEV source.

Association retains the selected current physical BSSID/channel, peer GO's
actual P2P capability and Device-ID and the caller's bounded P2P/WPS vendor
IEs. The client's Device-Info address and GO Device-ID remain protocol facts;
neither replaces the physical local/BSSID key or DATA address. Callers cannot
replace station-owned SSID/security/PHY elements. The generated association
request appends those exact vendor IEs and requires a successful P2P Status
from the matching response. Missing/duplicate/truncated identities, CCK basic
rates, Open security or an unrelated native role refuse before MAC7 or RF.

The original mode lifetime binds every hardware source fence. A real closed
all-RFH prefix follows old MAC removal and precedes the new station7 ADD;
only then may that exact retained client capture peer beacons. New MAC/link
receipts precede packet eligibility. Current NVM/MCC and host power/channel
facts remain mandatory; NO_P2P is checked over the actual occupied20MHz span.
Already-copied sources cannot survive native retirement or lend their role to
a later client, even with identical addresses and the same software mode.

Actual bound fallback0 beacons retain peer NoA index/descriptors separately
from physical key/port ownership. The generic Linux four-descriptor limit is
used here, distinct from GO's two-descriptor firmware notification. The
CTWindow is the actual lower7 bits, including zero/absence clearing, as in
Linux's MVM P2P station producer. The admitted MAC_CONFIG layouts define the
client CTWindow at byte48; new native commands preserve the actual station7,
association ID and profile-specific filter bytes. Peer Device-ID changes
require reassociation. Foreign MAC/link/channel/band copies confer no update.

Every real station packet boundary drains a bounded already-completed native
receive prefix after credit waits. Pending CTWindow blocks synchronous DATA;
the retained maintenance owner sends a source-current MAC7 update and waits
for its real receipt before DATA resumes. Asynchronous authentication/EAPOL/
management/data sends perform that same service after their credit waits.
A moving prefix, changed role/source, bad receipt or repeatedly changing NoA
keeps publication closed. A command ACK never substitutes for RSNA keys or
port authorization. Healthy terminal station/queue/PHY removal restores the
inactive physical MAC5/link default and retires the old client capture;
failed cleanup retains uncertain DMA under the original device stop owner.

API77 uses a distinct signed NIPW tag10 and exact physical/RF/firmware/NVM/
SMBIOS plus peer/device/request/channel program binding. Ordinary tag1, GO9
and DEVICE8 records cannot qualify it. The metadata-only
`gen2_client_transmit_power_request(bssid, ssid, frequency_mhz, request_ies)`
uses an actual observed GO and returns that proposal without creating a
measurement, role or RF grant. The native join reconstructs the same binding
before PHY/peer/queue I/O, retains the real signed source and requires its
actual existing SAR/link power transaction. Host policy and copied data fences
retain the original client lifetime as well as current qualification.

Four cases cover actual Sc/API89/Bz and API77 protected
association/vendor IEs, native station7/OFDM/CTWindow bytes, more-than64 queued
foreign records before a matching NoA update, native clear, real key/data RX
and TX, terminal restoration and original-copy retirement. Request/security
replacement, Open/GO-capability confusion, missing measured input and current
NO_P2P refusal have explicit negative assertions. CLIENT's public native
FRAME worker is §3.78 and the original receive-only REGISTER_FRAME/copy owner
§3.79. GO PS controls use the beacon-template NoA (§3.79).


### 3.78 Original CLIENT public FRAME terminal owner

The CLIENT8 netdev opts into the existing original-source deferred Radio
FRAME path, including NO_CCK and IFINDEX-only or matching IFINDEX/WDEV. It
accepts only bounded on-channel unprotected P2P public/vendor actions and
probe requests with exact original physical SA/BSSID and local protocol
DeviceInfo. Authentication/association, robust management and security/key
frames remain owned by the real station SME. Off-channel FRAME remains on
the independent native DEVICE owner rather than borrowing a CLIENT queue.

The public waiter reserves the same retained physical control worker as the
station. It captures its exact original association Arc, role lifetime,
controlled-port generation and Sc copy epoch before arbitrary source capture,
then retains the actual firmware/PNVM/PCI caps and callback-free original
source/admin/netdev guards. A closing borrowed waiter cancels admission but
never drops the driver's native future, command/packet DMA or original
reservation. Failed/uncertain native work uses the existing physical stop
owner with still-current device authority, retaining uncertain DMA.

Each FRAME separately needs actual initiating NVM/MCC and host permission,
including ACTIVE/non-radar/20MHz, NO_IR/DFS/NO_P2P and the already-applied
power bound. Sc retains its actual native MCC cell. API77 obtains a real
correlated MCC response, or the actual non-LAR NVM/IBSS permission, and binds
its acknowledged signed tag10 power owner. These are fixed concrete policy
providers, never an arbitrary environment callback disguised as a receipt.
The source-only command fence permits non-emitting configuration/MCC waits;
the initiating receipt is checked inside the real native packet publication
invoke after credit waits and the bounded completed-RFH prefix. Actual peer
NoA/CTWindow changes require their native MAC7 ACK before FRAME publication.

Real management queue and OFDM rate/encryption flags produce native TX and
terminal ACK/no-ACK. The fixed original proof is rechecked after final full
source/interface callbacks, then recorded once on that same original Radio
authority for the shared final TX_STATUS/cookie/deferred ACK fences. Receipt
construction excludes callback-capable periodic-scan policy and another AP,
DEVICE or existing FRAME request. No State/source callback is run inside its
fixed currentness method. An observed proof loss remains denied on all
original authority clones even if a provider later becomes permissive.

The exact API77 tag10 program identity includes the public P2P FRAME
producer/native terminal contract. Earlier data-only program bindings cannot
qualify this expanded emitting program. This metadata still creates no
measurement or grant. The four §3.77 CLIENT cases also cover raw IFINDEX
and matching-WDEV/NO_CCK, exact posted frame/OFDM6/key/queue
facts, more-than64 completed foreign notifications before current CTWindow,
held TX ownership, malformed/SME/protected frame refusal, current NO_IR and
an actual final source callback retiring the original native client. The
original REGISTER_FRAME/native receive owner and the complete admitted
baseline are §3.79.


### 3.79 CLIENT receive metadata and original native copy ownership

CLIENT8 REGISTER_FRAME uses the actual netdev IFINDEX or matching original
WDEV, current administrative UP, original delegated/source registration and
mode generation. Registration may precede association and carries no RF,
key, station, port or initiating NO_IR permission. Only bounded P2P public
Action and Probe-Request filters are admitted. Unknown concrete source
providers refuse rather than fall back to cached authority. Arbitrary source
pruning/capture callbacks run outside native State and registration locks.
A bounded real already-completed fallback-RFH prefix is drained before a
new registration is installed; adding/pruning registrations advances a
nonwrapping metadata epoch, so earlier copies cannot adopt the successor.

Hardware snapshots the exact original registrations, associated Native Arc,
firmware/PNVM/PCI source, open physical copy epoch and concrete native port
generation before RFH copying. The fixed receiver variants contain only the
original weak Sc or MVM device and atomic state observations, with no virtual
interface/source callback or State access. API77 additionally retains the
actual acknowledged signed power/source and controlled-port proof installed
by the real port admission owner. A receive subscription cannot borrow a
concurrent FRAME request's socket or initiating grant. Actual raw fallback0,
link, band where reported, channel, CRC/status, unprotected management class,
RA and BSSID facts plus the registered body prefix qualify each copy. NoA or
received protocol addresses never grant native RX, key or RF authority.

Prepared typed Radio delivery runs only after releasing State/control locks.
Full original source/interface callbacks prepare the message, then the exact
old native/source/port/copy/registration proof is checked again before the
fixed RadioReceiveFence delivery. Closure, DOWN/UP, namespace/mode change,
key/port epoch retirement, source-cap revocation or actual native association
retirement cannot attach an old frame to a fresh owner. Receive copies are
bounded64 metadata deliveries; overload drops metadata without advancing a
key PN or inventing delivery/native authority. Ordinary station parsing and
security still process their original packets; this path does not consume or
rewrite EAPOL/CCMP frames.

Linux's actual CLIENT MAC_CONFIG probe-request filter is bit5. It is enabled
only for a registered probe-request subscription and an actual associated
MAC7, following `mvm/mld-mac.c` and `mld/iface.c`; an unassociated ADD does not
set it. A later subscription sets a pending fixed native filter choice.
The retained ordinary maintenance owner sends the real source-current MAC7
update, and only its actual ACK commits probe-copy eligibility. This also
works while idle, without waiting for unrelated DATA. Fixed-only native
polling/publication refreshes the desired filter from actual current source
subscriptions; loss of the last subscription drives the same retained MAC7
clear and real receipt without retiring the unrelated station/data owner.
No dynamic pruning/provider callback runs in that refresh. Applied filter
state commits the bit in the actual sent command, independently of a desired
choice refreshed during its wait. Source loss during a held enable ACK thus
requires a subsequent real clear command/receipt; it cannot falsely commit a
clear from an enable ACK. Association receipts use their actual sent bytes
as well. Action metadata
needs no extra probe filter. CTWindow and filter updates share the actual MAC7
receipt without acquiring port/key authority. Their pending states block
emitting packet publication until the required command receipt completes.

The four CLIENT native cases also cover raw pre-association
REGISTER_FRAME with both selectors, registration under receive-only NO_IR
policy without native association, actual Action/probe RFH copies on
Sc/API89/Bz/API77, associated native probe-filter bytes/receipts, late probe
registration and idle maintenance, last-source loss with actual native filter
clear receipt and source loss during a held enable ACK followed by actual
clear receipt, foreign RA, replacement epoch retirement,
and a full preparation callback that retires the real original native client
before delivery. They are not hardware acceptance or measured RF evidence.

This completes the mandatory software paths of the admitted bounded P2P
baseline: actual DEVICE ROC6/SESSION2/API77 SESSION1, retained public discovery
and FRAME/REGISTER, actual GO9 userspace-SME/key/group-sequence/NoA/native
management/data/retirement, and actual CLIENT8/MAC7 association, real station
security/data plus public on-channel management/copy/retirement. One actual
primary data role and the existing bounded control-device ownership remain
the advertised concurrency; no extra software NIC or concurrent data role is
invented. Legacy20/OFDM is the admitted GO/CLIENT PHY, with optional widths,
six-GHz and richer modes unadvertised. DEVICE remains the actual off-channel
negotiation owner before group formation.

GO CTWindow/OPPPS public setters are supported through the beacon-template
NoA attribute, not through any MAC_CONFIG producer: the legacy `mac.h`
MAC_CONTEXT GO union still belongs to a different, unadmitted adapter and
cannot be transplanted into MAC_CONFIG. At GO start the driver-owned NoA
(index 0) replaces any SME-supplied NoA wholesale in the transmitted
template; the live setter merges None-preserving updates, bumps the NoA
index per update, and re-emits the template. Client CTWindow uses the
actual defined client field. Probe responses still project GO NoA from
firmware notifications only; driver-owned power-save values do not yet
project there. Adding legacy MAC_CONTEXT hardware/firmware, optional
concurrent roles or richer PHY would require new actual adapters/qualification
and advertisement. The `p2p` row is in
`research/implemented-pending-validation.tsv`, which records its current test
state; native acceptance and physical validation remain open.

### 3.80 Gen2/API77 WoWLAN (implementation; validation pending)

**Scope and firmware image.** WoWLAN is implemented for the native Gen2
MVM station on the 22000 transport (AX200 Cc / AX201 Qu/QuZ, §3.17).
`mvm_d3.rs::D3Api::admit` parses the retained executable and admits only
the exact surface every installed API77 image advertises: capability 17
(`IWL_UCODE_TLV_CAPA_CNSLDTD_D3_D0_IMG`) and capability 41
(`D0I3_END_FIRST`, set by every installed -77 image), API 53 (`WOWLAN_TCP_SYN_WAKE`), TLV18 flag 16
(`NEW_NSOFFL_LARGE`, not `SMALL`), LONG_GROUP command versions
`WOWLAN_CONFIGURATION` 6, `WOWLAN_PATTERNS` 3, `WOWLAN_TSC_RSC_PARAM` 5,
`PROT_OFFLOAD_CONFIG_CMD` 4, `D3_CONFIG_CMD` 4, and `PROT_OFFLOAD_GROUP`
notification versions `WOWLAN_INFO` 1, `WOWLAN_WAKE_PKT` 1, `D3_END` 1
(`iwl_mvm_d3_resume_notif_based`). Any other version, a non-unified image
or a non-22000 transport leaves WoWLAN unadvertised. Because the image is
unified, no separate D3 firmware (`IWL_UCODE_WOWLAN`) is loaded and keys
stay installed: Linux runs `iwl_mvm_switch_to_d3`/`iwl_mvm_d3_reprogram`
only for non-unified images. API89 (WOWLAN_INFO v3), Sc/Bz (Linux
`mld/d3.c`) and AX210-family API77 transports remain unadvertised.

**Advertisement and configuration.** `WirelessNetIface::wowlan_support`
returns `mvm_d3::support()` only for that admitted owner: disconnect, magic
packet and up to 20 bitmask patterns of 16..128 bytes at offset 0
(`mvm/mac80211.c`, `IWL_WOWLAN_*`), plus GTK-rekey offload and the
GTK-failure trigger (§3.120). The EAP/4-way/RF-kill triggers have no field
in the shared contract and stay unadvertised; nl80211 refuses them and
`set_wowlan` re-validates every configuration before retaining it.

**Suspend (`__iwl_mvm_suspend`).** `mvm_device.rs::system_suspend` with a
retained configuration and an open controlled port runs the retained
`Operation::WowlanSuspend`; an idle station falls through to the ordinary
§3.29 suspend exactly as `__iwl_mvm_suspend` returns 1 without net-detect
(with net-detect, §3.122).
`mvm_wowlan.rs::Owner::wowlan_suspend` drains TX completions (mac80211
`ieee80211_flush_queues`), then sends `WOWLAN_TSC_RSC_PARAM` v5 with the
host's current PTK and up to two GTK per-TID replay floors (merged across
RSS queues; non-QoS slot folded into TID 0 as in
`iwl_mvm_wowlan_get_rsc_v5_data`; omitted on an open BSS), `WOWLAN_CONFIGURATION`
v6 (filters, `qos_seq` = next sequence − 0x10, HT, MFP and the L3/NBNS/DHCP
filtering flags), `WOWLAN_PATTERNS` v3 when patterns exist,
`PROT_OFFLOAD_CONFIG_CMD` v4 and finally `D3_CONFIG_CMD` (10 s minimum
sleep). `runtime.rs::Hardware::d3_suspend` then follows
`iwl_trans_pcie_d3_suspend(reset = false)` for 22000: set
`CSR_HW_IF_CONFIG_REG_PERSISTENCE` (0x40000000), mask interrupts and clear
`MAC_ACCESS_REQ`/`INIT_DONE`; 22000 has no D3 doorbell handshake. Every DMA
allocation stays published for firmware. The netdev retires its port
generation and stops touching the transport while `wowlan_d3` is set; all
other control is refused. A D3 entry failure aborts suspend (Linux negative
return) and leaves the station terminal.

**Resume (`__iwl_mvm_resume`).** `Hardware::d3_resume` requests MAC access,
sets `INIT_DONE`, polls `MAC_CLOCK_READY`, re-enables MSI-X (including
additional RSS vectors), releases MAC access and treats
`CSR_RESET_REG_FLAG_NEVO_RESET` as "device was reset during suspend".
`Owner::wowlan_resume` first sends `D0I3_END_CMD` (`iwl_mvm_resume_firmware`
for 22000 with `D0I3_END_FIRST`; a failure restarts), then waits at most 333 ms (`IWL_MVM_D3_NOTIF_TIMEOUT`)
for `WOWLAN_INFO`, the wake packet when a packet reason is set, and
`D3_END`. The report follows `iwl_mvm_report_wakeup_reasons` and is
retained as `Device::wowlan_wakeup` (`mvm_d3::WakeReport`). The connection
is kept only without `IWL_D0I3_RESET_REQUIRE`, missed-beacon/deauth/ucode
error reasons or a GTK rekey firmware could not have performed (no KEK/KCK
handed, §3.120), for the expected station id. Keeping raises host PTK/GTK replay floors to the
firmware's counters (never lowers them), continues QoS sequence numbers
after firmware's last-used values and advances the drained TID0 queue by
the frames firmware sent (`iwl_trans_set_q_ptrs`, relative because the host
ring token keeps its allocation-time origin), then reopens the port under
current power/policy authority. Every other outcome, including a transport
or notification failure, fails the owner and runs the §3.29 full restart,
leaving the station disconnected for a new SME join, as Linux's
`IWL_MVM_STATUS_HW_RESTART_REQUESTED` + `ieee80211_reconfig`.

**Deliberate differences and remaining gaps.** `PROT_OFFLOAD_CONFIG_CMD`
carries the interface's ARP/NS addresses (§3.121), plus BTM when
capability 113 is set. The D3 MAC/device power-table re-send
(`iwl_mvm_power_update_device/mac` with `IWL_MVM_STATUS_IN_D3`) is not
performed: the already-qualified awake power program stays in force, so
no unmeasured D3 emitting program is introduced. The firmware error-table
check (`iwl_mvm_check_rt_status`) is replaced by the notification timeout
plus full restart. The shared contract has no
`ieee80211_report_wowlan_wakeup` event, so the report is a driver accessor.
Platform PME/wake-enable of the PCI function belongs to the system-PM
owner and is not claimed here. Native fixtures
(`drivers/wireless/iwlwifi/gen2/wowlan`) cover version admission, every
command/notification layout, magic-packet keep with restored counters and
DHCP afterward, disconnect-wake restart and rejoin, idle fallback and
reset-required restart. The `wow` row in
`research/implemented-pending-validation.tsv` records that they pass on
x86_64; aarch64 execution and physical D3 entry/exit on silicon remain
unvalidated.

### 3.81 Station cipher suites: GCMP-128/256 and BIP-GMAC-128/256

**Linux source.** `mld/mac80211.c::iwl_mld_hw_set_security` (`mld_ciphers`),
`mld/key.c::{iwl_mld_get_key_flags,iwl_mld_add_key_to_fw}`,
`mvm/mac80211.c::{iwl_mvm_mac_setup_register,__iwl_mvm_mac_set_key}`,
`mvm/sta.c::{iwl_mvm_send_sta_key,iwl_mvm_send_sta_igtk}`,
`mvm/rxmq.c::iwl_mvm_rx_crypto`, `mld/rx.c::iwl_mld_rx_crypto`.

**Advertised.** Both families list CCMP, GCMP, GCMP-256, AES-CMAC,
BIP-GMAC-128 and BIP-GMAC-256, after WEP-40/104 and TKIP where the
external supplicant installs those (§3.89); neither op-mode lists
CCMP-256 or BIP-CMAC-256. Gen2 lists GCMP/GMAC only with
`IWL_UCODE_TLV_CAPA_MULTI_QUEUE_RX_SUPPORT` (68, `iwl_mvm_has_new_rx_api`),
else CCMP and AES-CMAC. The module wiphys report the same lists.

**Selection.** The in-driver supplicant picks from the AP RSNE
(`rsn::Ciphers::select`): CCMP-128 when offered, else GCMP-256 or GCMP-128;
the AP's group cipher; under PMF the AP's group management cipher. An
optional-PMF AP with an unsupported BIP suite is joined without PMF; a
PMF-required one is refused. Gen3 (`sc_security::Profile`, 6 GHz plan, MLO
further links) and Gen2 (`station_plan`) pass the choice to the shared
JoinPlan; `security::Session::with_ciphers` then expects the pairwise Key
Length in M1/M3, derives a TK of that length and requires GTK/IGTK KDEs of
the group and management ciphers' lengths (16 or 32 octets).

**Firmware keys.** `security::Key` is the zero-padded 32-octet key field of
both ABIs with its cipher. SEC_KEY_CMD v1 flags: CCMP/AES-CMAC CIPHER_CCMP
(2), GCMP/BIP-GMAC-128 CIPHER_GCMP (5), GCMP-256/BIP-GMAC-256 also KEY_SIZE
(0x10); REMOVE and the MLO pairwise MODIFY carry the installed key's flags.
A data key at an IGTK/BIGTK index (or the reverse) is refused. Gen2
ADD_STA_KEY: CCM (2), GCMP (5), GCMP-256 adds KEY_32BYTES (bit 12); the
MGMT_MCAST_KEY IGTK uses CCM for AES-CMAC and GCMP (+KEY_32BYTES) for
BIP-GMAC. Firmware inserts the 8-octet IV on TX (new TX API, no
PUT_IV_SPACE).

**Receive.** Data and robust unicast management frames accept SEC_CCM or
SEC_GCM with MIC_OK like Linux; the PN header and per-key/TID replay
checks are shared (GCMP and CCMP headers are identical). Group-addressed
robust management frames are verified on the host with
`mfp::BipKeyStore` for the negotiated BIP suite (18- or 26-octet MMIE).

**Not covered.** (AP and P2P GO key suites: §3.84.)
The CONNECT RSNE's cipher choice is not followed; the driver picks from
the AP offer. WEP and TKIP are separate. Tests (unexecuted):
`smoke_iwl_sec_gcmp256_session_installs_32_octet_keys`,
`smoke_iwl_sec_key_cmd_gcmp_flags_match_linux`,
`smoke_iwl_sec_cipher_selection_follows_ap_offer`,
`smoke_gen2_sta_key_gcmp_flags_and_32_octet_key`, and extended
`smoke_iwlwifi_rekey_igtk_kde_parse`, MGMT_MCAST_KEY and SEC_KEY MODIFY
layout checks.

### 3.82 External supplicant over CONNECT (B7a)

**Linux source.** mac80211 `mlme.c::{ieee80211_mgd_assoc,ieee80211_send_assoc,ieee80211_assoc_success}`,
`cfg.c::{ieee80211_add_key,ieee80211_del_key,ieee80211_change_station}`,
`rx.c::{ieee80211_frame_allowed,ieee80211_deliver_skb_to_local_stack}`,
`tx.c::{ieee80211_build_hdr,ieee80211_tx_h_check_control_port_protocol,ieee80211_tx_control_port}`;
the driver side is `mld/key.c::iwl_mld_add_key`/`iwl_mld_remove_key`
(Bz/Sc), the API89 mvm path's SEC_KEY_CMD (AX210) and, for AX200/AX201,
`mvm/sta.c::{iwl_mvm_send_sta_key,iwl_mvm_send_sta_igtk}`. Code:
`external_sme.rs`, `connection_external.rs` + `device.rs` (Gen3),
`mvm_external.rs` + `mvm_device.rs` (Gen2), `module/netdev.rs` (Gen3
iwlwifi.ko), `module/mvm_netdev.rs` (Gen2 iwlwifi.ko).

**Advertised.** The Gen3 device, and the Gen2 device when its firmware
has the station key path (`wpa2`: ADD_STA_KEY v2/v3 with TKIP_MIC_KEYS
API, RX sync v1), return true from `supports_external_supplicant` (nl80211 NEW_KEY/DEL_KEY/SET_STATION,
CONTROL_PORT_FRAME, `CONTROL_PORT_OVER_NL80211`), `supports_control_port_tx_status`
and `supports_control_port_no_preauth`, as mac80211 does for every driver.
The PSK/SAE offloads stay: a CONNECT with a PMK or SAE password keeps the
in-driver owner, one without (802.1X, FT, OWE, a supplicant-run PSK
handshake) is `SecurityConfig::External`.

**Association.** Open System authentication, then the association request
with the supplicant's RSNE and RSNXE in place of the driver's and its
remaining elements appended (MDE, FTE, OWE DH, Extended Capabilities,
vendor elements); the elements the owner builds itself (rates, HT, VHT,
WMM, HE/EHT capabilities, Basic MLE) are dropped from the request copy.
The PHY/HE offer is negotiated as for an open join on the beacon without
its security elements; the RSNE's suites (`rsn::Ciphers::of_station`)
must be firmware-installable and MFP follows `NL80211_ATTR_USE_MFP`
(`sta->mfp`, firmware STA MFP flag). The response RSNE is the
supplicant's to validate. Without `NL80211_ATTR_CONTROL_PORT` the port is
authorized at association.

**Controlled port.** The control port protocol to the station or the PAE
group address passes a closed port, everything else needs authorization;
control-port frames go to the owner (`rx_control_port`, with the MPDU's
real decryption state) under `control_port_over_nl80211` (pre-auth too
unless `no_preauth`), otherwise to the netdev. TX drops all but the
control protocol from the station's own address while closed, protects
with the PTK once installed, and sends the control protocol unencrypted
under `control_port_no_encrypt` or a request's `no_encrypt`.

**Requests.** `add_key`/`del_key`/`set_port_authorized`/`tx_control_port`
validate synchronously (mac80211 errnos: -ENOENT for another peer or a
missing key, -EINVAL for an index/length mismatch or authorizing before
association, -EOPNOTSUPP for an uninstallable suite) and queue in order;
the maintenance worker applies them on the native owner: SEC_KEY_CMD v1
ADD/REMOVE for PTK (index 0), GTK (1..3) and IGTK (4..5) with the RSC as
the RX replay floor, an identical key never reinstalled
(`ieee80211_key_identical`), RX key epochs closed/reopened around each
change; control-port TX completes with `CONTROL_PORT_FRAME_TX_STATUS`
for a cookie. Link loss or a new CONNECT drops queued requests.

**Gen2 (API77).** `Credential::External`: the shared JoinPlan's
`SecurityMode::External { mfp }` builds the request with the supplicant's
elements (RSNE first, as given) and the RSNE's suites; the RSNA owner
starts without a session (`disable_tx(false)` after association) and its
readiness is the port. Keys: ADD_STA_KEY (PTK slot 0, GTK slot id+1) with
TX held by `disable_tx` around the change, BA retired and the RX epoch
resynchronized; IGTK through MGMT_MCAST_KEY and host BIP; every key
fingerprint enters the retired-key ledger, so reused material (which
mac80211 would accept) fails closed. Control-port frames are sent on the
management queue like the native EAPOL replies; the netdev may also send
the control port protocol. BA/A-MSDU batching is not used while the port
is closed or for the control protocol.

**iwlwifi.ko.** The module registers `FLAG_EXTERNAL_SME` (Gen2:
`mvm_netdev.rs`, under the same `wpa2` gate as built in), decodes
`SECURITY_EXTERNAL` CONNECTs (Gen2: `Credential::External`) and takes
`ADD_KEY`/`DEL_KEY`/`SET_AUTHORIZED`/`CONTROL_PORT_TX` events through the
same admission (Gen2: the built-in key-suite list, AEAD only under the new
RX API), applied by the service's maintenance step; received control-port
frames return as `CONTROL_PORT_RX`, and the Gen2 netdev admits the control
port protocol. The WIFI v2 host carries no control-port TX status, so the
module wiphy does not report it.

**Not covered.** Roaming (CONNECT while connected) with an external
supplicant returns -EOPNOTSUPP; P2P client, 6 GHz (SAE-H2E only), EHT and
MLO keep the in-driver owner; extended key ID and BIGTK are not
advertised; WPA1/TKIP/WEP: §3.89. Tests (unexecuted):
`smoke_iwl_ext_join_keeps_supplicant_elements`,
`smoke_iwl_ext_join_rejects_unsupported_requests`,
`smoke_iwl_ext_port_rx_follows_frame_allowed`,
`smoke_iwl_ext_port_tx_follows_build_hdr`,
`smoke_iwl_ext_requests_mirror_mac80211_errors`,
`smoke_iwl_ext_key_sequence_and_suite_decoding`,
`smoke_iwl_ext_connection_rx_retains_eapol`,
`smoke_iwl_ext_connection_tx_follows_port`,
`smoke_iwl_ext_gen2_ready_follows_port`, and in narf-wireless
`smoke_shared_join_external_rsna_goes_out_as_given`,
`smoke_shared_join_external_rsna_admission`.

### 3.90 Station power save (B8)

Linux mvm/power.c (AX200/AX201/AX210), mld/power.c (Bz/Sc),
fw/api/power.h and mac80211 mlme.c `ieee80211_powersave_allowed`; code in
`ps.rs`, `connection_ps.rs` (Gen3) and `mvm_ps.rs` (Gen2).

- **Policy.** `power_scheme` is Linux's default BPS, so
  `power_save_default()` is `Some(true)` (`WIPHY_FLAG_PS_ON_BY_DEFAULT`)
  and `set_power_save` updates `wdev->ps`. Both op-modes set
  `SUPPORTS_PS`/`SUPPORTS_DYNAMIC_PS`: no host dynamic-PS timer; the
  firmware enforces the RX/TX data timeouts. `vif->cfg.ps` is user PS AND
  associated AND authorized (802.1X port open, so EAPOL completes awake)
  AND a beacon seen (skipped on an MLO-capable mld wiphy). Scan, ROC and BA
  sessions need no driver PS change in Linux; firmware handles them.
- **Device power.** `POWER_TABLE_CMD` (v6 Gen2, v7 Gen3) carries
  `POWER_SAVE_ENA` at init. mvm clears it while `ps_disabled` and adds
  `NO_SLEEP_TILL_D3` only at v7; ECKV (`32K_CLK_VALID`) is BIOS data and
  is not acquired.
- **MAC power.** `MAC_PM_POWER_TABLE`: mvm always sends the 40-byte v2
  layout (`ENABLE_SMPS` at v2+), mld the 20-byte v3 layout at version 3,
  else v2. Keep-alive is max(3*DTIM*BI, 25 s); PM, LPRX (threshold 75 for a
  1/6 Mbps beacon, rate decoded from the beacon's `rate_n_flags` in the
  firmware's rate format), skip-DTIM (mvm LP scheme; D3 rule), the
  100 ms / D3 10 ms / P2P low-latency short timeouts and the uAPSD block
  (ACs, QNDP TID, snooze, heavy thresholds, misbehaving flag) follow the
  Linux builders exactly. Unknown command versions (99) leave the owner
  absent.
- **Beacon filter / abort.** `REPLY_BEACON_FILTERING_CMD` with
  `IWL_BF_CMD_CONFIG_DEFAULTS`, 60 bytes with `BEACON_FILTER_V4` else 44.
  mvm enables it from BEACON_INFO/AUTHORIZED with beacon abort only while
  PM is active; mld enables it on BEACON_INFO or CQM with abort always on.
  CQM threshold/hysteresis map to `bf_roaming_state`/`bf_energy_delta`.
- **U-APSD.** `IEEE80211_VIF_SUPPORTS_UAPSD` follows `uapsd_disable`
  (default BSS|P2P_CLIENT: off) and, on mvm, `UAPSD_SUPPORT`/
  `P2P_SCM_UAPSD`. mvm's `PSM_UAPSD_AP_MISBEHAVING_NOTIFICATION` records
  the AP and drops the uAPSD block until association elsewhere.
- **Ordering.** Device → MAC → filter, one command per receipt on the
  ordered maintenance worker (Gen3 `service_aggregation`, Gen2
  `Operation::Maintain` under the link qualification). A failed receipt
  leaves the slot unknown for resend. The iwlwifi.ko netdevs advertise
  `FLAG_POWER_SAVE` and apply `SET_POWER_SAVE`.
- **Port.** Gen3 installs the power-save owner when the association is
  programmed, before the 802.1X handshake (mac80211 BSS_CHANGED_ASSOC): the
  MAC power goes out in its awake form (the station is not yet
  `IEEE80211_STA_AUTHORIZED`) with the beacon filter (after BEACON_INFO)
  and the statistics request, and authorization then switches it to the
  PS form. Gen2 installs it with the data owner after association, and its
  first maintenance step sends the awake form before the port opens.
- **Not covered.** P2P-client PS on Gen3; D3 power (WoWLAN rounds); explicit
  beacon-filter disable at deauthorization (the MAC is removed);
  mvm U-APSD no-aggregation TCM detection (only with non-default
  `uapsd_disable`); the CSA/low-latency inputs (§§3.93–3.94).

### 3.91 CQM RSSI (B9)

Linux mvm/power.c `iwl_mvm_beacon_filter_set_cqm_params`, mvm/rx.c
`iwl_mvm_update_link_sig` (via `iwl_mvm_stats_ver_15` /
`iwl_mvm_handle_rx_system_oper_stats`), mld/power.c
`iwl_mld_enable_beacon_filter` and mld/stats.c `iwl_mld_update_link_sig`.

- **Advertisement.** `supports_cqm_rssi` on the station iftype only (the
  non-P2P station vif sets `VIF_BEACON_FILTER | VIF_SUPPORTS_CQM_RSSI`).
  `supports_cqm_rssi_list` is false, as in Linux: iwlwifi does not set
  `CQM_RSSI_LIST` and mac80211 refuses range configuration on a
  beacon-filter vif.
- **Configuration.** `set_cqm_rssi` stores the single threshold and
  hysteresis; the worker applies it as BSS_CHANGED_CQM: the beacon filter
  (§3.90) is resent with `bf_energy_delta = hyst` and
  `bf_roaming_state = -thold`; mvm also forgets the last event.
- **Measurement.** Gen2 API77 consumes `STATISTICS_NOTIFICATION` TLV v15
  (480 bytes, operational header checked) `per_mac[0]`; Gen3 requests
  periodic statistics at association (`SYSTEM_STATISTICS_CMD` clear, then
  5 s periodic, unless the MLO link-selection owner already did) and
  consumes `STATISTICS_OPER_NOTIF` `per_link[0]` (mvm: v3 only; mld: v3/v4).
  `sig = -beacon_filter_average_energy`; zero is skipped; LOW/HIGH with
  hysteresis exactly as the Linux iterators.
- **Delivery.** `NL80211_CMD_NOTIFY_CQM` (`notify_cqm_rssi`) from the
  Gen2/Gen3 workers; CQM beacon loss (existing) is unchanged.
- **Not covered.** (iwlwifi.ko carries CQM since §3.170.) Pre-v15 legacy statistics layouts (not used by the claimed firmware).
  mvm's synchronous wait for the clear-statistics notifications. BT-coex
  RSSI events from the same iterator (lane plat, B20).

### 3.92 SMPS toward the AP (B10)

Linux mvm/mac80211.c (`NL80211_FEATURE_STATIC_SMPS | DYNAMIC_SMPS` unless
`iwl_mvm_has_rlc_offload`), mvm/utils.c `iwl_mvm_update_smps` /
`iwl_mvm_rx_diversity_allowed`, mvm/phy-ctxt.c `iwl_mvm_phy_send_rlc`, and
mac80211 cfg.c `__ieee80211_request_smps_mgd`, mlme.c association and
`ieee80211_max_rx_chains`, chan.c `ieee80211_recalc_smps_chanctx`, ht.c
`ieee80211_send_smps_action`, status.c `ieee80211_handle_smps_status`; code
in `smps.rs`, hooks in `connection_ps.rs` and `mvm_ps.rs`.

- **Who.** Every claimed AX200/AX201/AX210 image has `RLC_CONFIG_CMD` v2,
  so mvm leaves SMPS to mac80211: `req_smps` AUTOMATIC resolves to DYNAMIC
  under power save, OFF otherwise. Bz/Sc (mld) have no driver SMPS; firmware
  does it under `POWER_FLAGS_ENABLE_SMPS` (§3.90) and the HT field stays
  "disabled". Wiphy HT capabilities keep SM PS disabled in both.
- **Association.** The (re)association request's HT SM Power Save field is
  rewritten from the resolved mode (Gen2 frame, Gen3 API89 element list).
- **Changes.** `set_power_save` re-requests AUTOMATIC; on an HT association
  an HT SM Power Save action (category 7, action 1, control 0/1/3) is sent
  on the management queue and the mode changes only once it was
  transmitted successfully (Gen3 TX status; Gen2 through the ordered PHY
  action transmitter, whose failure fails the station).
- **RX chains.** A new station channel context is 1/1; associated chains
  are needed/needed (OFF), 1/needed (DYNAMIC) or 1/1 (STATIC), with needed
  from the AP's HT/VHT/HE TX capabilities limited to the local chains. RX
  diversity (2/2) only in CAM, so under the default scheme the init RLC is
  now 1/1 (`0x1406` on two chains) and the post-association RLC v2 is sent
  from maintenance when the chain info changes.
- **Requesters.** BT coex / thermal / P2P-protection / firmware-dual-chain
  requests aggregate STATIC > DYNAMIC > AUTOMATIC and are ignored with one
  RX antenna. Thermal and firmware dual-chain are wired (§3.102); BT coex
  (B20) and the P2P client DYNAMIC request are not.
- **Not covered.** The Gen2 PHY command's own rxchain field is unchanged
  (Linux leaves it zero with RLC v2); P2P DEVICE/GO PHY RLC still uses the
  CAM diversity value (AP/GO keep full chains as Linux).

### 3.93 Station channel switch following (B11, Gen3)

Linux mac80211 spectmgmt.c `ieee80211_parse_ch_switch_ie`, mlme.c
`ieee80211_sta_process_chanswitch` / `ieee80211_csa_switch_work` /
`ieee80211_chswitch_post_beacon` / `ieee80211_sta_abort_chanswitch`,
mvm/mac80211.c `iwl_mvm_{pre,post,abort}_channel_switch`,
mvm/mac-ctxt.c `iwl_mvm_channel_switch_{start,error}_notif`,
mvm/mld-mac80211.c and mld/mac80211.c `switch_vif_chanctx`, mld/notif.c;
code in `csa.rs` (elements, chandef, state machine, firmware encodings)
and `connection_csa.rs` (Gen3 owner).

- **Flow.** Every claimed firmware advertises `CHANNEL_SWITCH_ERROR_NOTIF`
  (cc-a0-77 v1, API89/c103 v2), so mvm uses the firmware-timed "new
  flow": no `CHANNEL_SWITCH_TIME_EVENT_CMD`, no CSA session protection or
  beacon-filter disable, `channel_switch_rx_beacon` and
  `abort_channel_switch` return early. CHANCTX_STA_CSA semantics: the
  switch stays inside the association.
- **Elements.** CSA (37) or ECSA (60, operating class 81-84/112/115-130
  wins), Secondary Channel Offset (62), Wide Bandwidth Channel Switch (194,
  bare or in the Channel Switch Wrapper 196) and the operating-class
  chandef, downgraded to the association's width and checked for
  compatibility; an invalid switch on a beacon or protected action drops
  the link. Spectrum-management CSA actions (robust) and public /
  protected-dual ECSA actions from the AP are handled as mac80211's
  PROT/UNPROT sources (an unprotected public ECSA only blocks quiet TX
  until a beacon decides). Same-channel switches are ignored unless a
  quiet beacon CSA; band changes and targets the current regulatory
  program forbids disconnect.
- **Switch.** Start: mvm (AX210) sets `ps_disabled` (`ps::Station::
  set_vif_ps_disabled`; device/MAC power resent); quiet CSA blocks host TX
  on mvm (no `HANDLES_QUIET_CSA` without an MLO wiphy) while mld leaves it
  to firmware; nl80211 `CH_SWITCH_STARTED_NOTIFY`. `CHANNEL_SWITCH_START_NOTIF`
  (v3 link id 0) runs the SWAP_CONTEXTS reassignment on PHY 0: LINK
  MODIFY active=0, PHY REMOVE, PHY ADD on the new chandef, TX power for the
  new channel's ceiling (min AP constraint), LINK bind then activate, TLC
  width update when it changed, MAC power resend and (mvm) RLC resend. A
  start without a known CSA sends `CANCEL_CHANNEL_SWITCH_CMD` (3:6). The
  first beacon on the new channel posts the switch (mvm: MAC_CONFIG
  modify, `ps_disabled` cleared; nl80211 `CH_SWITCH_NOTIFY`); a CSA that
  disappears before the switch aborts it (as Linux, mvm keeps
  `ps_disabled` then). `CHANNEL_SWITCH_ERROR_NOTIF` COUNT_ERROR /
  LONG_DELAY_AFTER_CS / TX_BLOCK_TIMER_EXPIRED disconnects. The post-switch
  PHY is the AP's last operation elements re-encoded for the target and
  parsed by the ordinary beacon parser; later beacons are confirmed
  against it.
- **Not covered.** Gen2 AX200/AX201 is §3.95. 6 GHz and
  P2P-client owners keep "reassociation required"; the Sc/Bz MLD
  association follows per-link switches since §3.164. Linux uses a second
  PHY context (REASSIGN_VIF) when one is free; NARF keeps PHY 0
  (SWAP_CONTEXTS order). A switch never widens past the current width
  (a 160 MHz association keeps its 160 MHz VHT capability on another 160
  block, but one narrowed to 80 does not widen back), the EHT
  Bandwidth Indication element and an EHT Operation Information that names
  the old channel are not re-derived (the next beacon then fails the PHY
  confirmation as before), and broadcast CSA action frames are not
  consumed. AP-side `channel_switch`/`max_csa_counters`, CSA countdown in
  beacon templates and BSS color change are not implemented. iwlwifi.ko
  reports the switch through the host since §3.170.

### 3.94 Traffic-driven low latency (B13)

Linux mvm/utils.c TCM (`iwl_mvm_rx_handle_tcm`, `iwl_mvm_tx_pkt_queued`,
`iwl_mvm_calc_tcm_stats`, `iwl_mvm_tcm_iter`,
`iwl_mvm_update_low_latency`, `iwl_mvm_send_low_latency_cmd`) and
mld/low_latency.c; code in `low_latency.rs`, hooks in `connection_ps.rs`
(Gen3) and `mvm_ps.rs` (Gen2).

- **Detection.** More than 100 VO/VI (TID 4-7) packets inside the 10 s
  window turn the vif's `LOW_LATENCY_TRAFFIC` cause on at the next 500 ms
  evaluation; a window that ends at or below the threshold turns it off.
  mvm counts unicast data RX from the AP and every queued data MPDU (TX,
  A-MSDU batches count once); mld counts unicast QoS data RX only.
- **Firmware.** `LOW_LATENCY_CMD` (MAC_CONF_GROUP 0x3, `mac_id` 0,
  rx = tx = 1 or 0) on a change: mvm only with
  `IWL_UCODE_TLV_CAPA_DYNAMIC_QUOTA` (all claimed images have it, so no
  TIME_QUOTA update; a failed receipt is only logged), mld always (a
  failure reverts the cause). Then the MAC power update: `ps::Station`
  `low_latency` (mvm drops beacon abort; P2P short timeouts).
- **Not covered.** Low-latency scan type/dwell selection (NARF scans have
  no scan-type selection yet; lane sec owns scan flags), BT-coex vif change
  (lane plat), mld EMLSR retry, the P2P-client owners' low latency, the
  AP `LOW_LATENCY_VIF_TYPE` cause (mvm/mld start_ap for a non-P2P AP) and
  the debugfs/vendor-command causes. mvm's uAPSD non-aggregation TCM and
  airtime load classes are not consumed.

### 3.100 BIOS platform tables: ACPI/UEFI acquisition and commands

Linux `fw/regulatory.c`, `fw/acpi.c`, `fw/uefi.c`, `mvm/fw.c` and
`mld/regulatory.c`. `bios::acquire` (`bios.rs`) reads every table in the
op-mode's Linux order: `iwl_mld_get_bios_tables` for Bz/Sc (`mld/`),
`iwl_mvm_get_bios_tables` plus `ops.c`'s SGOM/STEP for AX200/AX201/AX210
(`mvm/`), then the per-command reads (DSM, WBEM, TAS, WRDD, SPLC) and the
transport reads (ECKV, DSBR for integrated Bz+, STEP for AX210+).

Sources. ACPI objects (WRDS, EWRD, WGDS, PPAG, WTAS, WRDD, SPLC, ECKV, WBEM,
DSBR, GLAI, WPFC) and the Intel Wi-Fi `_DSM` run through
`narf_power::pci_firmware::PciMetadata` (`object`, `dsm`; power §3.3a) at the
exact endpoint. UEFI variables (`UefiCnvWlan*`/`UefiCnvCommon*`, the
`CnvUefiWlanUATS/UNEB` maps, `WPFC`) come from `narf_efi::runtime::
get_variable` under the Wi-Fi or Wi-Fi/BT vendor GUIDs. `GET_BIOS_TABLE`
order holds: UEFI first only when ACPI GLAI reports a locked table status
(1..2), ACPI otherwise or on UEFI failure. Revision/extent validation is
Linux's per table, including the UEFI PPAG minimum-size classes, EWRD
profile count < 4, WGDS 3..8 profiles, WTAS revisions (ACPI 0..2, UEFI
1..2) and <= 16 blocked MCCs, DSM (ACPI function-0 bitmap with u8/u32
sizes, function 5 skipped; UEFI revision 4), WRDD China only, WBEM masked
to bits 0..1, and ACPI SPLC's literal Linux check (`value ==
ACPI_TYPE_INTEGER`). SGOM requires WGDS and clears group nibbles beyond the
valid profile count. The DMI PPAG and TAS allowlists use SMBIOS vendors.

Commands, in Linux order. LARI (after SoC configuration): MLD
LARI_CONFIG_CHANGE v12..v15 with raw-DSM handling and BIOS headers; MVM
LARI_CONFIG_EXTENSION then LARI_CONFIG_CHANGE (v1/v6/v8/v12 extents, the
Indonesia/SRD/China-2022 bitmap and per-version masks). Then PPAG (MLD
v7/v8 with TLV73 BIOS-revision check; MVM v1/v5/v7 behind capability 52,
v1 needing non-zero modes, in-range gains and capability 112 for China),
REDUCE_TX_POWER profile 1/1 (MLD v10/v11; MVM v3/v4/v5/v8/v9/v10 chosen as
`iwl_mvm_sar_select_profile` does), PER_CHAIN_LIMIT_OFFSET (MLD v5/v6; MVM
v1..v5 behind `iwl_sar_geo_support`), SAR_OFFSET_MAPPING_TABLE (MVM v2),
TAS_CONFIG (MVM v2..v5, MLD v5; US/Canada added to the block list off the
DMI list) and MCC_ALLOWED_AP_TYPE (MVM v1 on AX210+, MLD v1/v2). All-zero
LARI and unknown versions are not sent. Gen3 publishes them through the
§3.47 owner before the first emission (not at `config_fw` time); PPAG/SAR/geo
keep their empty-ACK requirement, the others accept any ACK as Linux does.

Not covered here: Gen2 publication (§3.101); ECKV/DSBR/STEP in the boot
context scratch and the MVM POWER_TABLE 32 kHz bit; WRDD as a regulatory
hint; WPFC in PHY_CONFIGURATION; UEFI OEM PNVM and reduced-power images;
puncturing applied to channel admission; profile selection beyond 1/1; the
module build, which has no KABI for ACPI objects, `_DSM` or GetVariable.
Tests are RAM BIOS scripts only (`drivers/wireless/iwlwifi/bios`).

### 3.101 Gen2 BIOS command publication

Linux `mvm/ops.c` (`iwl_mvm_get_bios_tables`) and `mvm/fw.c::iwl_mvm_up`.
The AX200/AX201 boot owner (`mvm_boot::Owner::configure`) acquires the
§3.100 tables with `mvm/` semantics before its first command, publishes
LARI_CONFIG_EXTENSION/LARI_CONFIG_CHANGE after SOC_CONFIGURATION, sets
`DEVICE_POWER_FLAGS_32K_CLK_VALID_MSK` in POWER_TABLE when ECKV reports a
valid external clock, and publishes PPAG, REDUCE_TX_POWER profile 1/1,
PER_CHAIN_LIMIT_OFFSET, SAR_OFFSET_MAPPING_TABLE and TAS_CONFIG after
device power. Linux sends these without reading a response payload; any
transport failure fails boot. Without BIOS data nothing extra is sent.

By default the BIOS tables are the Gen2 transmit-power authority, as in
Linux; the §3.11 signed qualification, and its SET_CHAINS replacing the BIOS
SAR, apply only with the `signed-tx-qualification` crate feature (user
decision, 2026-12-02). LED sync, UATS (AX210+ only) and RFI from
`iwl_mvm_up` are outside this step.

### 3.102 Thermal management: CT-kill, throttling, zone and cooling (B19)

Linux mvm/tt.c (AX200/AX201/AX210), mld/thermal.c (Bz/Sc), fw/api/phy.h;
code in `thermal.rs` (logic, layouts) and `runtime_thermal.rs` (transport
owner), hooks in `mvm_boot.rs`, `mld_start.rs`, `device.rs` and
`mvm_device.rs`.

- **Gating.** Firmware thermal management is `iwl_mvm_is_tt_in_fw`
  (capabilities 74 `CT_KILL_BY_FW` and 75 `TEMP_THS_REPORT_SUPPORT`) on mvm
  and always on mld. cTDP is capability 76 on mvm, always on mld. The phy
  commands are sent only at version 1 or unversioned; Linux sends any
  version.
- **Init.** After SoC configuration (Gen2: after the receive queues,
  before device power, as `iwl_mvm_up` orders it): the empty 20-byte
  `TEMP_REPORTING_THRESHOLDS_CMD` (4,0x04), which hands CT-kill and TX
  backoff to firmware. Without firmware thermal management, mvm instead
  sends the minimal `REPLY_THERMAL_MNG_BACKOFF` (0x7e, value 0: these
  families have no `pwr_tx_backoffs`). Then `CTDP_CONFIG_CMD` (4,0x03)
  START with the current cooling state's budget.
- **Budget.** The maximum depends on the RF type (`CSR_HW_RF_ID`): mvm
  JF 2000 and HR 2400 mW; GF 2880 (CDB 5200); FM 3450; otherwise 5550 (mld
  has no JF/HR case). The BIOS SPLC limit replaces it when it lies in
  [150, default] and is not 0xffff/0xffffffff. Gen2 takes it from the
  §3.101 acquisition and Gen3 from a direct SPLC read. Twenty states scale
  linearly down to 150 mW.
- **Notifications** are consumed on the receive path. `CT_KILL_NOTIFICATION`
  (4,0xFE) enters CT-kill. The transport stops as a failure would, and the
  device step reports the hardware block
  (`narf_wireless::rfkill::set_hw_blocked`, `iwl_m{vm,ld}_set_ctkill`), so
  cfg80211 shuts the interfaces down and refuses UP/scan/connect. After
  5 s the block clears and nothing restarts until the next operation.
  `DTS_MEASUREMENT_NOTIF_WIDE` (4,0xFF; mvm also the legacy 0xDD) is
  ignored by mvm during CT-kill. With firmware thermal management it only
  records the temperature. Without it, mvm runs `iwl_mvm_tt_handler` with
  the default parameters on each changed temperature: host CT-kill at
  118 °C (exit at 96 °C ends further handling), dynamic SMPS at 114/110 °C,
  and TX backoff steps 112..117 °C (200..10000), sent as
  `REPLY_THERMAL_MNG_BACKOFF` on the ordered worker. TX protection is a
  no-op under firmware rate scaling, as in Linux. mvm's
  `THERMAL_DUAL_CHAIN_REQUEST` (5,0xF6) is ignored with RLC offload.
- **SMPS.** The §3.92 owner gets `Requester::Thermal` (DYNAMIC while the
  host handler throttles) and `Requester::Firmware` (STATIC while firmware
  disables dual-chain on a 160 MHz HE link) on every worker step, Gen2 and
  AX210.
- **Zone and cooling device** (built in). The cooling device `iwlwifi`
  (mvm only with cTDP) maps NARF's 0..255 level to the nearest of the 20
  states. The ordered control slot sends the change as cTDP START (Gen3
  `start_thermal`, Gen2 `Operation::Thermal`). Without running firmware the
  change is dropped (Linux `-EIO`). The zone `iwlwifi_<n>` (mvm only with
  firmware thermal management) has no trips, matching Linux's
  `THERMAL_TEMP_INVALID` trips: it never crosses a band. It records every
  firmware-reported temperature (DTS, CT-kill); Linux reads
  `CMD_DTS_MEASUREMENT_TRIGGER_WIDE` on demand. The cooling device is
  unregistered when the transport is dropped.
- **Not covered.** NARF zones have no writable trips, so
  TEMP_REPORTING_THRESHOLDS stays empty, and they cannot be unregistered.
  NARF's governor drives every registered cooling device on any zone's band
  crossing; Linux binds the iwlwifi device only to zones that list it.
  Without firmware thermal management, Linux restarts firmware to measure
  before leaving CT-kill (`check_exit_ctkill`); NARF leaves after the
  duration, and the next boot's DTS notifications re-enter it if still hot.
  No on-demand DTS measurement or debugfs temperature test mode. In the
  iwlwifi.ko module: init commands and notification intake, and the
  CT-kill hard block (§3.174); no zone, cooling device or runtime commands.

### 3.103 Hardware RF-kill (B21)

Linux pcie/gen1_2 `iwl_pcie_handle_rfkill_irq` / `iwl_pcie_check_hw_rf_kill`
(`iwl_is_rfkill_set`: CSR_GP_CNTRL `HW_RF_KILL_SW`, bit 27, reads 0), mvm
`iwl_mvm_set_hw_rfkill_state` and mld `iwl_mld_set_hwkill`; code in
`runtime_thermal.rs` (the transport's hardware-kill owner, shared with
CT-kill, §3.102).

- **Detection.** The MSI-X `RF_KILL` hardware cause samples bit 27 and
  records the switch. After ALIVE the switch is read once
  (`iwl_pcie_check_hw_rf_kill` at firmware start; unified images run in
  RF-kill). While the transport is stopped its interrupts are masked, so the
  device step samples bit 27 under the source fence until the switch is
  released (Linux keeps only the RF-kill interrupt enabled while the device
  is down). An all-ones read (device gone) is ignored. The RAM model has no
  switch.
- **Reporting.** `radio_killed()` is CT-kill OR the switch
  (`iwl_mvm_is_radio_killed`, mld `radio_kill.hw || radio_kill.ct`). Each
  change goes to `narf_wireless::rfkill::set_hw_blocked` from the Gen3
  (`device.rs`) and Gen2 (`mvm_device.rs`) steps, even while the station is
  down (`wiphy_rfkill_set_hw_state`). cfg80211 then shuts the interfaces
  down and refuses UP/scan/connect.
- **Stop/start.** With unified images, mvm and mld do not stop the
  transport themselves; cfg80211's shutdown brings the device down. NARF
  stops the transport on the kill edge (the existing failure path). On
  release the block clears and nothing restarts until the next station
  operation, which recovers the firmware, as a user's UP does in Linux.
- **Not covered.** A switch that is already killed at probe is reported, but
  the probe-time firmware keeps running idle (Linux stops it after the NVM
  read). The soft rfkill block still only disconnects (`rfkill.rs`); the
  iwlwifi firmware keeps running under it. Commands are not refused with
  `-ERFKILL`. iwlwifi.ko reports the hardware block too (§3.174).

### 3.104 RFI mitigation (B22)

Linux mvm/rfi.c, fw/api/rfi.h, fw/regulatory.c `iwl_rfi_is_enabled_in_bios`.
mvm sends `RFI_CONFIG_CMD` (SYSTEM_GROUP 0x0B, the default DDR/DLVR
lookup table) from `iwl_mvm_up` only when `iwl_rfi_supported()` holds and
the `_DSM` RFI function (11) enables it. `iwl_rfi_supported()` is hard-wired
to false ("depends on a platform bugfix"), so Linux never sends
`RFI_CONFIG_CMD` or `RFI_GET_FREQ_TABLE_CMD`. mld has no RFI code beyond
command names and an unused EMLSR exit reason. NARF matches: no RFI command
is sent on any family, and the §3.100 `_DSM` read of function 11 stays
unused.

The one active Linux path, mvm's `iwl_rfi_deactivate_notif_handler`, is
ported: a SYSTEM_GROUP `RFI_DEACTIVATE_NOTIF` (0xFF, at least the 4-byte
`reason`) is consumed on the receive path and its reason logged
(`runtime_thermal.rs::rfi_notification`), on mvm firmware only. Not covered:
the debugfs RFI table read and the RFI configuration itself, which Linux
also keeps disabled.

### 3.105 Radio LED (B21)

Linux mvm/led.c, mld/led.c and mac80211 led.c (`ieee80211_led_radio`); code
in `led.rs` and `runtime_thermal.rs` (the transport's platform owner, shared
with thermal and RF-kill, §§3.102–3.103). Linux registers the LED on every
family (no device gating beyond `CONFIG_IWLWIFI_LEDS`); `led_mode`
defaults to `IWL_LED_RF_STATE` and NARF has no `led_mode` parameter.

- **Class device.** Built in, each radio registers one on/off LED
  (`max_brightness` 1) named `phyN-led` with `narf_drivers_leds`, once the
  wiphy has its index (`iwl_m{vm,ld}_leds_init`), and unregisters it when
  the transport's owner drops (`iwl_m{vm,ld}_leds_exit`).
- **Default trigger.** mac80211's `phyNradio` trigger lights the LED while
  the device is started and clears it when it stops. NARF's LED class has
  no mac80211 radio trigger, so the driver applies it from the device step
  (armed and not failed) while it is still selected. A user trigger, or a
  brightness write of 0 (`led_trigger_remove`), replaces it, as in Linux.
- **Device path.** A brightness change reaches the device once per change.
  mld always, and mvm with `IWL_UCODE_TLV_CAPA_LED_CMD_SUPPORT` (88), send
  `LEDS_CMD` (`WIDE_ID(LONG_GROUP, 0x48)`, `struct iwl_led_cmd` v2: `__le32
  status`) from the runtime command slot, only with running firmware;
  without it the change is dropped, as Linux returns. mvm without the
  capability writes `CSR_LED_REG` (0x094) with `CSR_LED_REG_TURN_ON` 0x60 /
  `_TURN_OFF` 0x20, also with firmware down. After each firmware start the
  current state is sent again (`iwl_mvm_leds_sync`, `iwl_mld_led_config_fw`).
- **Not covered.** The resync after boot goes through the runtime command
  slot rather than at its exact place in `iwl_mvm_up` / `iwl_mld_config_fw`.
  `led_mode` (blink, disable) is not configurable. iwlwifi.ko registers no
  LED (no LED class KABI).

### 3.106 BT coexistence runtime (B20)

Linux mvm/coex.c (AX200/AX201 and AX210, which mvm drives), mld/coex.c and
mld/mlo.c (Bz/Sc), fw/api/coex.h; code in `coex.rs` (decisions and
layouts) and `runtime_coex.rs` (the transport's coexistence owner, kept in
the boxed platform owner of §3.102).

- **Init.** `BT_CONFIG` (v6, `struct iwl_bt_coex_cmd`) at each firmware
  start: mode `BT_COEX_NW`; mvm enables `SYNC2SCO`, `MPLUT` only with
  `IWL_UCODE_TLV_CAPA_BT_MPLUT_SUPPORT` (67) and `HIGH_BAND_RET`
  (`iwl_mvm_send_bt_init_conf`); mld always `MPLUT | HIGH_BAND_RET`.
  Sending it clears the last notification, the last `BT_COEX_CI` and mld's
  `bt_is_active`. (NARF previously sent the mld body to mvm firmware.)
- **Intake.** mvm: `BT_PROFILE_NOTIFICATION` (legacy 0xCE, at least the
  40-byte `iwl_bt_coex_prof_old_notif`) is consumed on the receive path and
  re-evaluated (`iwl_mvm_bt_coex_notif_handle`). mld: `BT_COEX_GROUP`
  `PROFILE_NOTIF` is consumed; it is applied only when firmware advertises
  notification version 1 and the body has 12 bytes; all zero means BT off.
- **Station SMPS (mvm).** The station link's `IWL_MVM_SMPS_REQ_BT_COEX`
  request (smps.rs, §3.92): STATIC from `BT_VERY_HIGH_TRAFFIC` with
  `COEX_SCHEMA_2` (45), else from `BT_HIGH_TRAFFIC`; DYNAMIC from
  `BT_LOW_TRAFFIC`; AUTOMATIC off 2.4GHz, before association, or with the
  PHY's `rrc_status` bit. Gen2 (`mvm_ps.rs`) and AX210 (`connection_ps.rs`)
  feed it each step; mld has no driver SMPS.
- **Before AX210 only (AX200/AX201).** On a notification or a station link
  change (`iwl_mvm_bt_coex_vif_change`: association, channel, width) the
  2.4GHz station channel becomes the primary channel inhibition
  (`iwl_ci_mask`, 20 / 40 below / 40 above) and `BT_COEX_CI` (24 bytes) is
  sent when it differs from the last one. The station's reduced TX power
  (`BT_COEX_UPDATE_REDUCED_TXP`, `sta_id | BIT(7)`) follows the averaged
  beacon signal against -62/-65 dBm, off under the LOOSE LUT
  (`iwl_get_coex_type`), with BT off or unassociated, with the RSSI-event
  hysteresis of `iwl_mvm_update_link_sig` / `iwl_mvm_bt_rssi_event`. Both
  commands go out from the runtime command slot (built in) and from the
  station's power-save maintenance (both builds), without a version lookup,
  as Linux sends them.
- **EMLSR input (mld).** `bt_is_active` reaches link selection
  (`iwl_mld_emlsr_disallowed_with_link`: `EXIT_BT_COEX` on a 2.4GHz link).
- **Not covered.** (mld `iwl_mld_emlsr_check_bt` is §3.162.) The channel
  inhibition covers the one station vif: an AP/GO on 2.4GHz is not made
  primary, so no secondary channel or 10 s TCM swap
  exists. A station that left keeps the last inhibition until the next
  notification, as Linux. The 2.4GHz non-shared-antenna choice for
  host-rate frames (`iwl_mvm_get_tx_ant` with
  `iwl_mvm_bt_coex_is_shared_ant_avail`) is not applied. The rs.c inputs
  (`coex_agg_time_limit`, `is_mimo_allowed`, `is_ant_avail`,
  `is_tpc_allowed`, `ttc_status`) and the TX-command `tx_prio` do not apply:
  these firmware-TLC families use the new TX API and beacon template v9.
  The debugfs `bt_force_ant` and `bt_tx_prio` overrides are not offered.
  iwlwifi.ko: intake, `BT_CONFIG`, the Gen2 SMPS request and the Gen2
  commands through station maintenance; no runtime slot.

### 3.107 Firmware error logs (B28)

Linux fw/dump.c `iwl_fwrt_dump_error_logs` (run by mvm `iwl_mvm_nic_error`
and mld `iwl_mld_nic_error` before anything else), fw/img.c
`iwl_fw_lookup_assert_desc`, iwl-drv.c (`UMAC_DEBUG_ADDRS` /
`LMAC_DEBUG_ADDRS`, `iwl_parse_dbg_tlv_assert_tables`) and the
`iwl_m{vm,ld}_alive_fn` table pointers; code in `fw_dump.rs` (sources,
layouts, lines) and `runtime_fw_dump.rs` (SRAM and peripheral reads).

- **Table addresses.** The firmware file's TLV 54 (8 bytes) and 55 (32
  bytes; another length fails the load, as `invalid_tlv_len`) and each ini
  `REGIONS` TLV of type `SPECIAL_DEVICE_MEMORY` (sub types 5/7/10/14/16/18/20:
  UMAC, LMAC1/2, TCM1/2, RCM1/2; `base_addr + offset`, cache-control bits
  masked) name tables first. ALIVE (v6/v7/v8) then supplies LMAC1 and UMAC
  unless a TLV did, and LMAC2 always; mvm ignores a zero UMAC pointer.
- **Dump.** On a fatal MSI-X cause (not an all-ones read: the device is
  gone) the transport prints, in Linux's order and line format: each LMAC
  table (`Loaded firmware version`, error id with its assert description,
  interruptlink2, data1-3; an absent LMAC1 pointer is reported, a hardware
  error value aborts that table), the UMAC table (with the PNVM-missing
  hint), TCM1/RCM1/TCM2/RCM2 when a TLV named them, IML/ROM
  (`UMAG_SB_CPU_{2,1}_STATUS`, `SB_MODIFY_CFG_FLAG` in UMAC peripheral
  space), the 16 FSEQ registers and, on Bz/Sc, `CSR_FUNC_SCRATCH`. SRAM is
  read through `HBUS_TARG_MEM_RADDR/RDAT` under NIC access
  (`MAC_ACCESS_REQ`, Bz `BZ_MAC_ACCESS_REQ`, a 15 000-read bounded poll);
  peripheral registers with Linux's 20-bit (pre-AX210) or 24-bit mask.
  Both builds (no KABI needed).
- **Not covered.** The "Transport status" word (NARF has no `trans->status`
  bitmap; only `valid` is printed), the firmware file name in the version
  line, Linux's device reset before reading after a hardware-error value,
  `INIT_ERRLOG_PTR` / `RUNT_ERRLOG_PTR` fallbacks (ALIVE always supplies
  LMAC1 on these families), the `CURRENT_PC` TLV PC registers, the
  ini debug TLVs (`DEBUG_INFO`, `BUFFER_ALLOCATION`, `HCMD`, `TRIGGERS`,
  `CONF_SET`) with the DRAM monitor buffer, region collection into a crash
  dump record and devcoredump (NARF has no generic devcoredump; the GPU
  drivers keep self-contained FileOps dumps), debugfs, testmode and vendor
  commands.

### 3.110 Monitor mode (Gen3 MLD-API owners; implementation, validation pending)

Linux: iwlwifi sets `WANT_MONITOR_VIF` and never combines a monitor with
another interface. mld/mac80211.c and mvm/mld-mac80211.c add the vif as
`FW_MAC_TYPE_LISTENER` with `MAC_CFG_FILTER_PROMISC | ACCEPT_CONTROL_AND_MGMT
| ACCEPT_GRP | ACCEPT_BEACON | ACCEPT_PROBE_REQ`, activate its link on the
monitor chanctx and add the `STATION_TYPE_BCAST_MGMT` monitor/sniffer
station with its TID-8 queue (`iwl_mld_add_mon_sta`,
`iwl_mvm_mld_add_snif_sta`); RX sets `RX_INCLUDES_FCS`.

**NARF.** The Gen3 netdev (`device.rs`, `monitor_device.rs`) switches its
single role into and out of `NL80211_IFTYPE_MONITOR` only while down
(`set_iftype`), moving the netdev to the radiotap link layer.
`set_monitor_channel` validates the chandef as `cfg80211_chandef_usable`
does against the actual NVM (every subchannel valid, 2.4/5 GHz HT40
direction, NVM 40/80/160 MHz flags, 6 GHz width bitmaps); 20/20NOHT/40/80/
160 MHz are accepted, 80+80 and 320 MHz are refused. The default channel is
cfg80211's first channel of the first band. `MNTR_FLAGS` CONTROL and
OTHER_BSS are accepted (they only move mac80211 FIF totals the fixed
listener filter already passes); FCSFAIL, PLCPFAIL, COOK, ACTIVE and
SKIP_TX are refused. On administrative UP the pump starts
`monitor_session::Session` (default link/MAC replacement, LISTENER
`MAC_CONFIG` with MLD-op-mode HE/EHT support, `LINK_CONFIG` add,
`PHY_CONTEXT` with width/`iwl_mvm_get_ctrl_pos`, link activation, monitor
`STA_CONFIG`, `SCD_QUEUE_CONFIG` TID 8) and only after those receipts
begins the `narf_net` monitor RX generation. DOWN, mode change, suspend or
failure ends the generation and runs the ordinary transport stop; the next
UP or station operation restarts the firmware. Gating: MAC_CONFIG 3 /
LINK 8 / PHY 6 (MLD) or MAC 2 / LINK 2 / PHY 4 (API89), queue config v3
and rates format v2/v3; `WirelessModes::MONITOR` is advertised only then.

**RX metadata** (`monitor_rx.rs`). Each `REPLY_RX_MPDU_CMD` (v1 48-octet
or v3 64-octet descriptor) becomes mac80211's `ieee80211_rx_status`:
mvm/rxmq.c for API89/Gen2 (PLCP-start TSF unless TSF_OVERLOAD, HE common/
SU/MU/MU-EXT/TB/TB-EXT descriptor PHY data, RU allocation, HE-MU SIG-B,
L-SIG length, default-queue A-MPDU reference and EOF) and mld/rx.c for
Sc/Bz (rate_n_flags-only HE, EHT TLV with GI/LTF and one user_info word,
HE/EHT single-frame EOF). Signal/chains, short preamble, legacy rate,
HT/VHT/HE rate fields, GP2 TIMESTAMP (us, PLCP signal acquisition, 22 us
accuracy) and the retained FCS follow Linux. `narf_wireless::monitor::
encode_rx` is a field-for-field port of `ieee80211_add_rx_radiotap_header`
(including per-chain namespaces, mac80211's VHT/HE fill and TLVs at the
end). CRC/overrun failures are dropped (no FCSFAIL); a high-band CCK rate
or an unknown TSFT rate leaves RATE/TSFT absent instead of Linux's index-0
or zero value.

**Not covered.** Frame injection (now §3.112/§3.113),
`PHY_AIR_SNIFFER_NOTIF` (MLD U-SIG/EHT/VHT/HE-MU details), `RX_NO_DATA_NOTIF`
no-PSDU captures (now §3.114 for mvm), `NL80211_EXT_FEATURE_MU_MIMO_AIR_SNIFFER`
and the debugfs sniffer AID/PTP timestamps, transmit-status monitor copies,
the Gen2 (API77) listener (now §3.111) and the `iwlwifi.ko` module. Kernel tests
(`drivers/wireless/iwlwifi/monitor`, `wireless/monitor`) cover the radiotap
layouts and descriptor decoding only and are not yet executed.


### 3.111 Gen2 (API77) monitor listener (implementation, validation pending)

Linux: the 22000 firmware runs mvm with the MLD-API MAC/LINK commands
(`iwl_mvm_mld_mac_ctxt_cmd_listener`, `__iwl_mvm_mld_assign_vif_chanctx`).
Its captured API77 tables carry no `STA_CONFIG_CMD`, so the sniffer station
is mvm/sta.c `iwl_mvm_add_snif_sta` → `iwl_mvm_add_int_sta_common`:
ADD_STA v12, STA_MODE_ADD, MAC 0, no address, `IWL_STA_GENERAL_PURPOSE`
(STATION_TYPE_BCAST_MGMT), all TIDs TX-disabled, then its TID-8 queue
(`iwl_mvm_tvqm_enable_txq`, `IWL_MAX_TID_COUNT`).

**NARF.** `mvm_monitor.rs` (retained `Owner`) and `mvm_monitor_device.rs`
(netdev) mirror the Gen3 owner of §3.110: down-only role switch with the
radiotap link layer, cfg80211's default chandef, `set_monitor_channel`
validated by the shared `monitor_wire::Plan` against the actual NVM, and on
administrative UP: the inactive MAC/link/DQA/awake preparation and MCC
receipt (`prepare_scan`), every subchannel valid with its NVM 40/80/160 MHz
flag in the current MCC (or non-LAR NVM) map, default link/MAC removal,
LISTENER `MAC_CONFIG` v1 (no link-less HE), `LINK_CONFIG` add, legacy
`PHY_CONTEXT` v1/v2 with width and `iwl_mvm_get_ctrl_pos` plus RLC v2,
link activation, the ADD_STA sniffer station (ADD_STA_SUCCESS required) and
`SCD_QUEUE_CONFIG` TID 8. Only after those receipts does the `narf_net`
capture generation begin (`Phase::MonitorActive`). DOWN, role change,
failure or system suspend (held until resume) retire the generation and run
the AP owner's transport stop; the next listener or station operation
restarts the firmware through `Operation::Recover`. Captures use the
`iwl_rx_mpdu_desc_v1` (48-octet) geometry with mvm/rxmq.c metadata and rate
format v2 (`mvm->fw_rates_ver` from mvm/ops.c, `sc_he::mvm_rates_version`).
Gating: the validated legacy station/PHY tuple (`ap_gen2_wire::Adapter`),
PHY_CONTEXT v1/v2, queue config v3 and rates v2; `WirelessModes::MONITOR`
is advertised only then. 6 GHz does not exist on these parts.

**Not covered.** As in §3.110 (injection is §3.112/§3.113, carried in
`iwlwifi.ko` through the KABI monitor-TX hook).
Tests (`drivers/wireless/iwlwifi/monitor`, unexecuted):
`smoke_iwl_mvm_monitor_snif_station_layout`,
`smoke_iwl_mvm_monitor_span_matches_ctrl_pos`.

### 3.83 Userspace MLME: AUTHENTICATE/ASSOCIATE/DEAUTHENTICATE/DISASSOCIATE (B7b)

**Linux source.** mac80211 `mlme.c::{ieee80211_mgd_auth,ieee80211_prep_connection,ieee80211_auth,ieee80211_send_auth,ieee80211_rx_mgmt_auth,ieee80211_mark_sta_auth,ieee80211_mgd_assoc,ieee80211_do_assoc,ieee80211_assoc_success,ieee80211_mgd_deauth,ieee80211_mgd_disassoc,ieee80211_set_disassoc,ieee80211_report_disconnect}`;
the driver side is the station add at prep (mld/sta.c `iwl_mld_add_sta`,
mvm `iwl_mvm_mac_sta_state` NOTEXIST→NONE), `mgd_prepare_tx` session
protection and the AUTH→ASSOC update. Code: `connection.rs`
(`prepare_links`, `Prepared::{authenticate,request_association}`,
`complete_association`: the in-driver association is now these phases in
order), `connection_mlme.rs` (frames, response classification, security
adoption), `device_mlme.rs` (authentication state and the nl80211 calls).

**Advertised.** Gen3 (AX210 mvm API89, Bz/Sc mld) returns true from
`supports_userspace_mlme` when the wiphy is not MLO-capable (no admitted
EHT PHY): NARF's nl80211 has no MLO AUTHENTICATE/ASSOCIATE, so an
MLO-capable wiphy keeps CONNECT with in-driver further links. With it
nl80211 advertises AUTHENTICATE/ASSOCIATE/DEAUTHENTICATE/DISASSOCIATE and
`NL80211_FEATURE_SAE`, and (as for every mac80211 driver) no longer the
PSK/SAE handshake offloads, so wpa_supplicant runs its own SME; CONNECT
keeps the in-driver owner for other callers.

**Authentication.** `NL80211_AUTHTYPE_OPEN_SYSTEM`, `FT` and `SAE` map to
WLAN_AUTH 0/2/3; SAE takes transaction and status from AUTH_DATA. Shared
key and Network-EAP (WEP/LEAP) and FILS are refused. The first AUTHENTICATE
for a BSS prepares the native owner (`prepare_links` on the beacon without
its security elements, as for an external join; 6 GHz is refused), then
sends up to `IEEE80211_AUTH_MAX_TRIES` frames; the response is classified
as `ieee80211_rx_mgmt_auth` does (expected algorithm/transaction, SAE
anti-clogging/H2E/PK status waiting for userspace, SAE commit then
confirm) and returned as the received frame; every try timing out reports
`cfg80211_auth_timeout`. Another AUTHENTICATE to the same BSS continues on
the prepared owner; another BSS, a denial or a timeout destroys the state
(stop and repair of the partially configured owner). The state expires
5 s after authentication (`IEEE80211_AUTH_WAIT_ASSOC`), 2 s after an SAE
step (`IEEE80211_AUTH_WAIT_SAE_RETRY`) and at the end of the 10.24 s
session protection armed at prep. A current association is left first
without a frame on air (`ieee80211_set_disassoc(.., tx = false)`) and
reported as a local deauthentication.

**Association.** Only on the authenticated state of the same BSS. A
supplicant RSNE makes the external-supplicant association of §3.82
(`external_sme::Join`, USE_MFP, the control port); without one an
unprotected BSS associates with the supplicant's other elements appended
(the driver-built ones dropped); privacy without an RSNE (WEP) is refused.
`prev_bssid` sends a Reassociation Request naming it. Up to
`IEEE80211_ASSOC_MAX_TRIES` requests; a rejection returns the response
frame and destroys the state; success runs `complete_association` and
publishes the link. Keys, authorization and control-port frames then
follow §3.82.

**Leaving.** DEAUTHENTICATE of the authenticating BSS sends the frame and
destroys the state (DEAUTHENTICATE event); of the current AP, and
DISASSOCIATE, the owner's teardown sends the requested subtype and reason
(none for a local state change) and reports DEAUTHENTICATE/DISASSOCIATE
plus DISCONNECT. Carrier loss of a userspace-SME association is reported as
a local deauthentication (wpa_supplicant ignores DISCONNECT with its own
SME).

**Not covered.** Gen2 (AX200/AX201) is §3.180; the iwlwifi.ko module (the
WIFI v2 host has no MLME events) keeps CONNECT only; MLO and 6 GHz over MLME; FT
over the DS and SA Query (no station REGISTER_FRAME/FRAME); association
comeback (status 30) is treated as a rejection; an AP Deauthentication
received while authenticating ends the state without forwarding the frame,
and an AP-initiated disconnect is reported with reason 1, not the AP's.
Tests (unexecuted): `smoke_iwl_mlme_auth_frame_matches_mac80211`,
`smoke_iwl_mlme_auth_response_states`, `smoke_iwl_mlme_assoc_security_choice`,
`smoke_iwl_mlme_frame_layouts`.

### 3.112 Monitor frame injection (Gen3; implementation, validation pending)

Linux: a packet socket on the monitor netdev reaches mac80211
`ieee80211_monitor_start_xmit`, which validates the radiotap/802.11 extents,
refuses the frame unless `cfg80211_reg_can_beacon` holds for the monitor
chandef, parses `ieee80211_parse_tx_radiotap` and transmits through the
monitor vif. iwlwifi sends it on the monitor station queue
(`iwl_mvm_tx_skb_non_sta` → `snif_queue`; mld `mon_sta`) with
`IWL_TX_FLAGS_ENCRYPT_DIS` (no hardware key) and `IWL_TX_FLAGS_CMD_RATE`
(no station): `iwl_mvm_get_inject_tx_rate` / `iwl_mld_get_inject_tx_rate`
for an injected rate, otherwise the lowest rate of a vif without basic rates
(1 Mbps CCK on 2.4 GHz, 6 Mbps OFDM elsewhere) on the management antenna
(`iwl_mvm_next_antenna(valid, 0)`), converted to rate format v2 on mvm
(`iwl_mvm_v3_rate_to_fw`).

**NARF.** `narf_net` routes every transmit on a radiotap netdev to the hook
the driver binds to its capture generation (`enable_monitor_tx`, net spec
§3.1a); `narf_wireless::monitor::parse_tx` is mac80211's parser. When the
Gen3 listener starts (`monitor_session::Session::start`), it installs an
emission program only if the host policy and the firmware MCC permit
ACTIVE, non-radar operation on every subchannel of the monitor chandef
(`host_channel_power`/`channel_power` with `probe`); the program is the AP
owner's initiating `Program::new(..).with_ap()` on the primary at the lowest
subchannel ceiling, followed by the platform power and `TX_POWER` command at
that ceiling. Otherwise the listener stays receive-only and no hook is
bound (transmits fail, as mac80211's refusal drops them). The hook buffers
up to 32 frames (`monitor_session::Host`); the pump parses each frame,
computes `rate_n_flags` (`monitor_inject.rs`) and publishes it without
waiting (`Hardware::enqueue_injected` → `DataQueue::send_injected`), each
publication re-checking the program, device source and 6 GHz TPE state.
Control frames with 10/16-octet headers are accepted on this path only; a
Protected body is sent as injected. A frame mac80211 would drop, or one the
program refuses, is dropped; a failed transport stops the listener.

Deliberate differences: a legacy radiotap rate is mapped onto the IWL rate
table by bitrate (Linux passes the band-relative mac80211 index unconverted,
which on 5 GHz selects a CCK index); a VHT NSS is encoded as the 0-based
field (Linux passes the 1-based count to `u32_encode_bits`, swapping one and
two streams); the management antenna is not toggled on failed TX status.

**iwlwifi.ko.** The module carries the same injection: the KABI
`narf_netif_monitor_enable_tx` registers the module callback for the
capture generation the kernel token names (the bus trampoline enters
module text through the transmit call gate; DOWN/mode/namespace/rebind
retire it with the generation, a fresh capture starts receive-only).
The Gen3 module listener installs the same emission program
(`Session::start_listener` with the policy source and TX chains) and
buffers into the shared `monitor_session::InjectQueue`, drained by the
service step through the same `drain_injection`/`enqueue_injected`
publication. A refused emission program or hook leaves the listener
receive-only.

**Not covered.** Gen2 (API77) injection is §3.113. 6 GHz
injection, injected-frame TX status and its antenna toggle, A-MSDU
injection (`OFFLD_AMSDU`), the per-frame retry count, mac80211's
local-address vif selection, and per-subchannel
re-validation after start (the program re-checks the primary). Tests
(unexecuted): `net/monitor` `monitor_injection_needs_the_current_generation_hook`;
`bus` `smoke_module_netif_monitor_token_generation_fence` (injection
registration, foreign-owner refusal and gate delivery);
`wireless/monitor` `smoke_monitor_parse_tx_legacy_flags`,
`smoke_monitor_parse_tx_ht_vht`, `smoke_monitor_parse_tx_iterator_namespaces`;
`drivers/wireless/iwlwifi/monitor` `smoke_iwl_monitor_inject_legacy_rates`,
`smoke_iwl_monitor_inject_ht_vht_rates`,
`smoke_iwlwifi_ko_monitor_inject_queue_generation_fence`.


### 3.84 AP/GO key suites: GCMP-128/256 and BIP-GMAC-128/256

**Linux source.** mvm/mac80211.c `__iwl_mvm_mac_set_key` and
mld/mac80211.c `iwl_mld_mac80211_set_key` on an AP vif (CCMP, GCMP,
GCMP-256 hardware keys; AES-CMAC/BIP-GMAC IGTKs, in software on an AP
without beacon protection), mac80211 wpa.c `ieee80211_crypto_gcmp_encrypt`
/ `gcmp_special_blocks` and `ieee80211_crypto_aes_gmac_encrypt`. Code:
`ap_wire.rs` (`rsn_ciphers_native`, `Plan::{ciphers_installable,key_cipher_allowed}`),
`ap_session.rs` key admission, `p2p_go_key.rs` (host GCMP), `ap_bip.rs`
(host BIP-GMAC), `runtime_rx_multi.rs` (`ap_aead_ciphers`).

**Admission.** The AP plan accepts an RSNE whose group and pairwise suites
are CCMP-128, GCMP-128 or GCMP-256 and whose group management suite is
AES-CMAC, BIP-GMAC-128 or BIP-GMAC-256, with START_AP's crypto settings
naming the same suites; the AEAD suites need the new RX API on API77 (the
station's §3.81 gate) and are always available on the MLD-API firmware.
CCMP-256, BIP-CMAC-256, TKIP and WEP stay refused (neither op-mode lists
them for an AP). NEW_KEY installs a PTK with one of the RSNE's pairwise
suites, a GTK with its group suite and an IGTK (index 4/5) with its group
management suite (BIP-CMAC-128 when omitted), each with the suite's key
length; SEC_KEY_CMD v1 carries the suite's flags (§3.81).

**Host keys.** The GO's host group key encrypts with CCMP or GCMP (nonce
A2 ‖ PN5..PN0, the CCMP AAD and header, a 16-octet MIC); the host BIP
(API77 AP without BIGTK TX, and the GO) protects with AES-CMAC or
BIP-GMAC-128/256 (`narf_crypto::bip`, the same key ID and 48-bit IPN).
`GET_KEY` sequence reports name the key's real suite. AP RX accepts
firmware-decrypted CCM or GCM status (`rx_decrypted`).

**Not covered.** No hardware validation; BIP-CMAC-256/CCMP-256 (not in
Linux iwlwifi). Tests (unexecuted): `smoke_iwl_ap_aead_cipher_admission`,
`smoke_iwl_go_host_gcmp_group_round_trip`, `smoke_iwl_ap_host_bip_gmac_mmie`.

### 3.85 User TX power limit (B16, part)

**Linux source.** mac80211 `cfg.c::ieee80211_set_tx_power` /
`ieee80211_get_tx_power`, `iface.c::__ieee80211_recalc_txpower` (link power
= min(channel, user, AP)), BSS_CHANGED_TXPOWER into mvm/mac80211.c
`iwl_mvm_set_tx_power` and mld/power.c `iwl_mld_set_tx_power`
(REDUCE_TX_POWER SET_LINK, 1/8 dBm). Code: narf-wireless
`WirelessNetIface::set_tx_power` + `user_power_level` (SET_WIPHY
`NL80211_ATTR_WIPHY_TX_POWER_SETTING`/`_LEVEL`), `runtime.rs`
(`Hardware::{set_user_tx_power,take_user_tx_power_pending}`),
`connection.rs` (`prepare_links`, `service_power`), `device.rs`,
`mvm_txpower.rs`, `mvm_power.rs` (`prepare_power_inner`), `mvm_device.rs`.

**Behaviour.** AUTOMATIC clears the limit; LIMITED and FIXED cap at whole
dBm (a negative or non-dBm level is -EOPNOTSUPP, as mac80211). Gen3: the
association's first REDUCE_TX_POWER and `service_power` take
min(regulatory ceiling, AP limit, user level); a change re-sends the link
power from the maintenance worker. Gen2: the Linux or signed link power
from `current_power` (signed maximum/gain unchanged) is further bounded by
the user level at preparation, and a change re-sends SET_LINK from
`station_security` maintenance (`IWL_DEV_MAX_TX_POWER` still only at the
22 dBm ceiling). `tx_power_dbm` (GET_INTERFACE) reports the associated
link's committed power.

**Not covered.** AP and P2P GO link power: §3.182
(iwlwifi.ko: §3.170); per-vif power (NL80211_FEATURE_VIF_TXPOWER
is not advertised: the limit is wiphy-wide). RTS/fragmentation thresholds,
antennas, bitrate mask, TX power insertion and ack signal (rest of B16) are
not done. Tests (unexecuted): `smoke_iwl_user_tx_power_bounds_link`,
narf-wireless `smoke_nl80211_frag_threshold_sched_scan_and_random_sn`
(extended with SET_WIPHY TX power).

### 3.95 Station channel switch following on Gen2 (B11, AX200/AX201)

Linux mvm/mac80211.c `iwl_mvm_{pre,post,abort}_channel_switch` and
`iwl_mvm_channel_switch` (dummy op), mvm/mac-ctxt.c
`iwl_mvm_channel_switch_{start,error}_notif`, mvm/sta.c
`iwl_mvm_csa_client_absent` / `iwl_mvm_sta_modify_disable_tx`,
mvm/mld-mac80211.c `__iwl_mvm_mld_{un,}assign_vif_chanctx` (SWAP_CONTEXTS),
rs-fw.c `rs_fw_vht_set_enabled_rates`; mac80211 as in §3.93 (csa.rs). Code
in `mvm_csa.rs`, owned by the prepared data owner.

- **Flow.** cc-a0-77 advertises `CHANNEL_SWITCH_ERROR_NOTIF` (v1), so mvm's
  firmware-timed new flow applies; without it no owner is installed and the
  old "changed WMM/HT profile" drop stays. P2P-client owners keep it too.
  Beacons, spectrum-management CSA actions (robust: under PMF only when the
  firmware decrypted them with the station key and the management PN
  advances) and public / protected-dual ECSA actions run the csa.rs state
  machine with the association's width as `conn->bw_limit` (a later switch
  may widen back to it). A target the Gen2 PHY/power owner cannot use (NVM
  or current MCC permission for each subchannel, host power) drops the
  link; this includes radar and NO_IR channels, which the Gen2 power stage
  never transmits on (Linux follows the AP there).
- **Switch.** Pre: `ps_disabled` (MAC power resent); a quiet CSA holds host
  TX (no `HANDLES_QUIET_CSA`). `CHANNEL_SWITCH_START_NOTIF` (unlisted on
  cc-a0-77, so v1 `id_and_color`, MAC 0): ADD_STA modify DISABLE_TX
  (no NO_HOST_DISABLE_TX API; only for an open port, NARF's ADD_STA
  station encoding rather than STA_DISABLE_TX_CMD), then LINK_CONFIG
  ACTIVE=0, PHY_CONTEXT REMOVE/ADD on the new chandef with RLC v2,
  REDUCE_TX_POWER SET_LINK for the new channel from the §3.11 source,
  LINK_CONFIG bind (mask 0) and ACTIVE|RATES_INFO, TLC (5:15) when the
  width changed (VHT at 20 MHz drops MCS9), MAC power and SMPS RLC resend.
  Every channel-bound record moves (PHY, power owner, link, association
  and data status, AP peer, BSS entry). A start without a known CSA sends
  `CANCEL_CHANNEL_SWITCH_CMD` (3:6, as Linux, unversioned); error
  COUNT/LONG_DELAY/TX_BLOCK_TIMER disconnects. Post (first beacon on the
  new channel): ADD_STA DISABLE_TX cleared for an open port, MAC_CONFIG
  modify, `ps_disabled` cleared, nl80211 `CH_SWITCH_NOTIFY`; host TX
  resumes. The retained profile then takes that beacon's HT/VHT operation
  when it describes the programmed chandef with unchanged HT protection;
  anything else is the existing profile-change drop.
- **Not covered.** The HE operation, BSS color and MU EDCA stay as
  associated (a change drops the link as before); no ADD_STA width flag
  update (Linux sends none either). iwlwifi.ko reports the switch since
  §3.170.

### 3.96 HE station TWT, MU EDCA, UL OFDMA and MU-MIMO (B12)

Linux iwl-nvm-parse.c `iwl_iftype_cap` (station HE capabilities),
mvm/mac80211.c `he_if_types_ext_capa_sta` / `tm_if_types_ext_capa_sta`
and the PROTECTED_TWT ext feature, mvm/mac-ctxt.c
`iwl_mvm_mac_ctxt_cmd_sta_get_twt_policy` (mvm/mld-mac.c, HE only),
mld/iface.c `iwl_mld_fill_mac_cmd_sta`, mld/mac80211.c `ext_capa_base`;
mac80211 mlme.c `ieee80211_assoc_config_link` /
`ieee80211_twt_req_supported` / `ieee80211_twt_bcast_support`; code in
`twt.rs`.

- **Protected TWT.** cc-a0-77, API89 and c103 set
  `IWL_UCODE_TLV_CAPA_PROTECTED_TWT` (56): Gen2 and Gen3 advertise
  `NL80211_EXT_FEATURE_PROTECTED_TWT` (narf-wireless
  `supports_protected_twt`). An HE association whose association response
  RSNXE sets Protected TWT Operations puts `PROTECTED_TWT_SUPPORTED` (bit 3)
  in the MAC_CONFIG client `data_policy` (offset 44) on the association
  MAC (Gen3 mvm/mld; Gen2, also re-sent after a channel switch).
- **TWT requester / broadcast TWT.** iwlwifi's station HE capabilities set
  neither HE MAC CAP0 TWT_REQ nor CAP2 BCAST_TWT, so mac80211 never sets
  `twt_requester`/`twt_broadcast` and `TWT_SUPPORTED` / `BROADCAST_TWT_SUPPORTED`
  are never sent; NARF matches this (no TWT bit claimed). mvm's Extended
  Capabilities TWT Requester bit only accompanies the timing-measurement
  entry (`WNM_80211V_TIMING_MEASUREMENT_CONFIG_CMD`, B18); mld has none.
- **MU EDCA / UL OFDMA.** MU EDCA parameters are already applied
  (sc_he.rs / mvm_he.rs link `trig_based_txf`). Trigger-based UL OFDMA and
  UORA are firmware functions (no driver command beyond the HE link and
  station contexts).
- **Not covered.** VHT MU-MIMO: Linux advertises VHT SU beamformee (4 STS)
  and MU beamformee on these RFs (`vht_mu_mimo_supported`), so mac80211
  sets `mu_mimo_owner` and records `MU_GROUP_MGMT_NOTIF` (DATA_PATH 0xFE)
  through `ieee80211_update_mu_groups`; the firmware tracks the groups
  itself and `UPDATE_MU_GROUPS_CMD` is only re-sent on a hardware restart
  or for a monitor. NARF advertises no VHT or HE beamformee role (the
  Gen2/Gen3 receive-rate filters would first have to admit beamformed and
  MU PPDUs), so no AP adds it to an MU group and the notification is not
  consumed. The wider Linux HE MAC/PHY capability set (multi-TID
  aggregation, OMI, HE beamformee, MCS 8-11) stays outside the bounded
  local HE profile. The `COEX_HIGH_PRIORITY_ENABLE` data-policy bit is BT
  coex (B20).

### 3.113 Gen2 (API77) monitor frame injection (implementation, validation pending)

Linux: mvm/tx.c `iwl_mvm_tx_skb_non_sta` sends a monitor vif's frame on
`mvm->snif_queue` with `snif_sta.sta_id` through `iwl_mvm_set_tx_params`
(22000: `iwl_tx_cmd_v9`, `IWL_TX_FLAGS_ENCRYPT_DIS | IWL_TX_FLAGS_CMD_RATE`,
`iwl_mvm_get_tx_rate_n_flags` → `iwl_mvm_v3_rate_to_fw` for
`fw_rates_ver` 2). mac80211 recalculates the monitor vif's txpower on
chanctx assignment and mvm/mld-mac80211.c `iwl_mvm_mld_link_info_changed`
sends it as REDUCE_TX_POWER SET_LINK (`iwl_mvm_set_tx_power`).

**NARF.** When the API77 listener of §3.111 has started, the owner
(`mvm_monitor.rs` `monitor_emission`) installs an injection program only if
the host policy permits initiation without DFS on every subchannel of the
monitor chandef and the current firmware MCC (LAR MCC_UPDATE reply, or the
non-LAR NVM map with NVM_CHANNEL_IBSS) has VALID/ACTIVE/20MHz without RADAR
on each, as the API77 AP program requires on its channel. The program is a
new emission class, `Emission::MonitorInject` (NIPW tag 11), used in both
§3.11 modes: with `TxPowerSource::Linux` (default) its link power is the
lowest host ceiling over the span capped at the 22 dBm NVM default
(`IWL_DEV_MAX_TX_POWER` at the cap), sent as SET_LINK on MAC 0; with
`signed-tx-qualification` the netdev loads
`iwlwifi/mvm-api77-monitor-inject-power-v11-<mac>.bin` and its SAR table is
sent first. Its fence (`mvm_ap_power.rs` `Plan::new_monitor`) re-checks
every subchannel against the host policy; the `mld_policy` dispatch
(`MvmPower::Monitor`, `Program::new_mvm_monitor`) refuses AP/GO fences and
vice versa. Otherwise the listener stays receive-only. With the program
installed the netdev binds the `narf_net` hook (cookies are unique across
Gen2/Gen3 hosts; a static registry maps them to the netdev) and the pump
drains up to 32 buffered frames per step onto the sniffer queue with the
§3.112 `Injector` (rate format v2) and `iwl_tx_cmd_v9`.

**iwlwifi.ko.** The Gen2 module listener starts with the same power
source (`monitor_power_source`: Linux by default, the signed tag11
program under `signed-tx-qualification`, absence receive-only), builds
the same `Injector` from the NVM TX chains and rate format, registers
the KABI monitor-TX hook for the capture generation, and drains the
shared injection queue onto the sniffer queue in its service step.

**Not covered.** As in §3.112 (TX status and antenna toggle, A-MSDU,
retry count, vif selection); the program re-checks the
firmware MCC flags of the primary only after start. Test (unexecuted):
`drivers/wireless/iwlwifi/monitor` `smoke_iwl_mvm_monitor_injection_power_role`.

### 3.114 Monitor no-PSDU captures: RX_NO_DATA_NOTIF (mvm; implementation, validation pending)

Linux: mvm/ops.c dispatches `RX_NO_DATA_NOTIF` (DATA_PATH_GROUP 0xf5) from
the default RX queue to mvm/rxmq.c `iwl_mvm_rx_monitor_no_data`: the
notification (`iwl_rx_no_data`, 40 octets; `_ver_3`, 48 octets, from
notification version 3) is decoded as a TSF_OVERLOAD descriptor (PHY words
d0/d1, on-air-rise GP2, chain energies and channel from `rssi`, band from
channel > 14) through `iwl_mvm_rx_fill_status`, with `RX_FLAG_NO_PSDU` and
`zero_length_psdu_type` SOUNDING (NDP), NOT_CAPTURED (unmatched HE-MU/TB)
or VENDOR, `RX_FLAG_FAILED_PLCP_CRC` for any RX error, and the VHT/HE NSS
from the RX vector's NSTS. mac80211 writes `IEEE80211_RADIOTAP_ZERO_LEN_PSDU`
and RX_FLAGS `BADPLCP` and delivers the radiotap-only frame to monitors.

**NARF.** `narf_wireless::monitor::RxStatus` gains `zero_length_psdu` and
`failed_plcp`; `encode_rx` then requires an empty frame without FCS and
writes the one-octet field (bit 26, after HE-MU) and BADPLCP. The mvm
decoder (`monitor_rx.rs` `Capture::no_data`, version from the firmware's
notification table) feeds the same fill as REPLY_RX_MPDU_CMD, and both the
Gen2 (§3.111) and the API89 Gen3 listener pumps publish these captures from
RX queue 0. Linux mld registers no RX_NO_DATA handler: the MLD decoder
refuses it. Deviations: Linux decodes HE-MU d2..d4 from uninitialized stack
words for a no-data PPDU; NARF uses zero (no MU-EXT RU/SIG-B data); EHT
no-data notifications are dropped (no mvm EHT part is driven).

**Not covered.** The debugfs HE sniffer AID filter
(`HE_AIR_SNIFFER_CONFIG_CMD`, `iwl_mvm_add_rtap_sniffer_config`), mac80211's
per-monitor chandef frequency filter and rate validation, MLD
`PHY_AIR_SNIFFER_NOTIF`, and `iwlwifi.ko`. Tests (unexecuted):
`wireless/monitor` `smoke_monitor_rx_zero_length_psdu`;
`drivers/wireless/iwlwifi/monitor` `smoke_iwl_monitor_no_data_capture`.


### 3.86 Station statistics and survey (B14)

**Linux source.** mac80211 sta_info.c `sta_set_sinfo` (counters, signal,
RX rate, `sta_estimate_expected_throughput` over airtime.c
`ieee80211_rate_expected_tx_airtime`), status.c TX status accounting;
mvm/mac80211.c `iwl_mvm_mac_sta_statistics`, `iwl_mvm_set_sta_rate`,
`iwl_mvm_mac_get_survey`; mvm/rx.c `iwl_mvm_handle_rx_statistics_tlv`,
`iwl_mvm_handle_rx_system_oper_stats`,
`iwl_mvm_handle_rx_system_oper_part1_stats`; mld/stats.c
`iwl_mld_mac80211_sta_statistics`, `iwl_mld_process_per_link_stats`,
`iwl_mld_process_per_sta_stats`; mld/scan.c `iwl_mld_mac80211_get_survey`.
Code: `station_stats.rs` (shared), `connection_stats.rs` (Gen3),
`mvm_stats.rs` (Gen2), `runtime.rs` (TX status / radio counters),
narf-wireless `rate::expected_throughput_kbps`.

**GET_STATION.** Per association: RX bytes/packets, last signal and chain
signals (`iwl_mvm_get_signal_strength`) for every MPDU whose transmitter
is the AP, the last unicast data RX rate, TX bytes/packets per queued
frame, TX retries (`failure_frame`) and failures (no SUCCESS/DIRECT_DONE)
from TX_CMD responses since the station was added, connected and
inactive time (last RX or ACK, compressed BA included), BEACON_LOSS 0
(CONNECTION_MONITOR: mac80211 never counts one here). Op-mode fields:
the TLC_MNG_UPDATE_NOTIF TX rate (station 0, FLAG_RATE; rate format v2
converted to v3), the firmware average energy of station 0
(SIGNAL_AVG), the beacon average signal and, mvm only, BEACON_RX
(`num_beacons + accu_num_beacons`; the accumulation follows the CLEAR
flag on v15 and mvm's sticky `statistics_clear` after the association's
clear request on API89). Sources: Gen2 STATISTICS_NOTIFICATION TLV v15
(480 octets) unless SYSTEM_STATISTICS_CMD exists; Gen3 the periodic
STATISTICS_OPER_NOTIF (mvm v3 only, mld v3/v4). mld while EMLSR runs two
links adds no driver fields; an MLD station gets no top-level RX rate or
expected throughput (mac80211 `valid_links`). EXPECTED_THROUGHPUT is
mac80211's estimate from the TX rate (no `get_expected_throughput` op).
The worker publishes a snapshot after each receive batch; GET_STATION
reads it for the current BSSID.

**GET_SURVEY.** `supports_survey` on both op-modes. mvm with
`IWL_UCODE_TLV_CAPA_RADIO_BEACON_STATS` reports the radio-wide record
(no frequency): TIME_RX/TIME_TX, and on API77 (legacy statistics) also
TIME and TIME_SCAN; API89 takes the PART1 v4 per-link sums (`accu` grows
at the association's clear). mld reports nothing (its channel survey
needs an AP ACS scan).

**Not covered.** Values only refresh from periodic notifications (Linux
requests statistics synchronously per query); before the first one the
average/beacon fields are absent. EHT and 320 MHz rates (not in
`RateInfo`); HE RU allocation beyond the 106-tone flag on RX; per-TID
stats, BSS_PARAM, STA_FLAGS, RX_DROP_MISC, management-frame TX bytes;
the ACS channel survey (CHANNEL_SURVEY_NOTIF) of AP scans (iwlwifi.ko:
§3.170). Tests (unexecuted):
`drivers/wireless/iwlwifi/stats` `smoke_iwl_station_rate_n_flags_to_rate_info`,
`smoke_iwl_station_rx_tx_accounting`,
`smoke_iwl_station_statistics_notifications`,
`smoke_iwl_station_published_record`; `wireless/rate`
`smoke_rate_expected_throughput_mac80211_airtime`; the extended
`smoke_nl80211_ext_power_reg_interface_station`.

### 3.87 Scan features (B15)

**Linux source.** mvm/mac80211.c `iwl_mvm_mac_setup_register` and mld/mac80211.c
(wiphy features and scan ext features), mvm/scan.c
`iwl_mvm_build_scan_probe`, `iwl_mvm_max_scan_ie_fw_cmd_room`,
`iwl_mvm_scan_umac_flags_v2`; mld/scan.c `iwl_mld_scan_build_probe_req`,
`iwl_mld_scan_max_template_size`, `iwl_mld_scan_get_cmd_gen_flags`; mac80211
main.c `scan_ies_len`, util.c `ieee80211_put_preq_ies` (MIN_CONTENT). Code:
`scan_features.rs`, `device.rs` (`scan_with_flags`), `six_ghz_scan.rs`
(`Active::min_content`), `mvm_device.rs`, `module/netdev.rs`; narf-wireless
`ScanFeatures`, `ScanFlags`, `scan_features()`.

**Advertised.** Both op-modes: `NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR`
(SCHED_SCAN_RANDOM_MAC was already set by the scheduled owners),
`LOW_PRIORITY_SCAN` and `SCAN_MIN_PREQ_CONTENT`; ACCEPT_BCAST_PROBE_RESP,
FILS_MAX_CHANNEL_TIME and OCE_PROBE_REQ_HIGH_TX_RATE on mld always and on
AX210 mvm with `IWL_UCODE_TLV_API_OCE` (33); OCE_PROBE_REQ_DEFERRAL_SUPPRESSION
on mvm only before SCAN_REQ_UMAC v15. `max_scan_ie_len` is the driver template
room (mvm 512 - 35, - 3 with `CAPA_DS_PARAM_SET_IE_SUPPORT`; mld 474) less
mac80211's own IEs (19 + HT 28 + VHT 14 + HE 57, + 5 with a 6 GHz band, + 55
with EHT). `max_scan_ssids` stays 20 (PROBE_OPTION_MAX). SET_SCAN_DWELL stays
unadvertised (Linux iwlwifi does not set it).

**Behaviour (Gen3).** A RANDOM_ADDR request randomizes the probe source with
the request's address/mask (`get_random_mask_addr`) in the 2.4/5 GHz and 6 GHz
templates. The caller's probe elements follow the band segments in the common
segment of the 2.4/5 GHz template (the 6 GHz template already did); elements
the driver generates (SSID, rates, DS, HT/VHT, HE/EHT) are refused and an
overflowing template is -EINVAL. MIN_PREQ_CONTENT leaves only the rates in the
band segments. ACCEPT_BCAST_PROBE_RESP / OCE_PROBE_REQ_HIGH_TX_RATE /
FILS_MAX_CHANNEL_TIME set `IWL_UMAC_SCAN_GEN_FLAGS_V2_OCE`. LOW_PRIORITY and
DEFERRAL_SUPPRESSION change nothing in the v2 command, as in Linux (mac80211
uses low priority only for software scans). iwlwifi.ko now places the KABI's
probe elements in the 2.4/5 GHz template too.

**Behaviour (Gen2).** The AX200/AX201 owner scans passively (no SSIDs are
admitted), so a random source and caller elements are accepted and have no
probe to change; the OCE ext features stay unadvertised.

**Not covered.** SCAN_START_TIME / BSS_PARENT_TSF (no scan start TSF or parent
TSF in narf-wireless scan results); the low-latency scan type
(`iwl_mvm_get_scan_type`, mld scan type): NARF refuses triggered scans while
associated, so every scan is the unassociated type; ND_RANDOM_MAC_ADDR (no
net-detect); the WFA TPC and DS parameter elements Linux adds to legacy
templates; scheduled-scan probe elements and flags; the P2P device's scans;
iwlwifi.ko random MAC / flags (not in the WIFI v2 KABI) and its 512
`MAX_SCAN_IE_LEN`. Tests (unexecuted): `drivers/wireless/iwlwifi/scan`
`smoke_iwl_scan_random_source_and_ie_room`,
`smoke_iwl_scan_common_probe_elements`; extended `wireless/nl80211`
`smoke_nl80211_frag_threshold_sched_scan_and_random_sn`.

### 3.88 RTS threshold and the remaining wiphy settings (B16)

**Linux source.** mvm/mac80211.c `iwl_mvm_mac_set_rts_threshold` (stores
`mvm->rts_threshold`, consumed only by the pre-22000 `iwl_mvm_set_tx_cmd`
TX_CMD_FLG_PROT_REQUIRE), mld/mac80211.c `iwl_mld_mac80211_set_rts_threshold`
(returns 0); `iwl_mvm_op_{get,set}_antenna`, `iwl_mld_{get,set}_antenna`;
mac80211 cfg.c `ieee80211_set_wiphy_params`, `ieee80211_set_antenna`,
`ieee80211_set_bitrate_mask`.

**Implemented.** SET_WIPHY RTS_THRESHOLD is accepted and retained on Gen2 and
Gen3 (`rts_threshold()` starts at `u32::MAX`, cfg80211's off); it has no
firmware effect on the claimed families, as in Linux.

**Linux parity without code.** TX bitrate mask: neither op-mode has
`set_bitrate_mask` and both set HAS_RATE_CONTROL, so mac80211 returns
-EOPNOTSUPP (NARF does not list the command). ACK signal: iwlwifi never sets
`NL80211_EXT_FEATURE_ACK_SIGNAL_SUPPORT`.

**Not covered.** Fragmentation threshold (mac80211 fragments in software for
these drivers; NARF has no TX fragmentation, so SET_WIPHY FRAG_THRESHOLD stays
-EOPNOTSUPP: a stack gap, not a driver one); antennas (Linux
`iwl_mvm_op_set_antenna` for 22000/AX210 and `iwl_mld_set_antenna` store the
masks while mac80211 is stopped, re-derive the NVM band capabilities through
`iwl_reinit_cab` and apply them at the next start, whose `iwl_send_tx_ant_cfg`
and PHY configuration use `iwl_mvm_get_valid_tx_ant`; NARF boots the firmware
once at registration, sends TX_ANT_CONFIGURATION then and fixes chains and PHY
capabilities in the device, so neither `antenna_info` nor `set_antenna` is
reported); TX power insertion (mvm advertises
`NL80211_FEATURE_TX_POWER_INSERTION` with
`IWL_UCODE_TLV_CAPA_TXPOWER_INSERTION_SUPPORT`, mld always; it needs station
mgmt-frame TX with TX_CMD_FLG_WRITE_TX_POWER for TPC action frames, which NARF
lacks); the user TX power level on the AP/GO link power (§3.85 gap: the AP/GO
power owners' qualified REDUCE_TX_POWER/SET_LINK receipts do not take it). Test (unexecuted):
`drivers/wireless/iwlwifi/rts` `smoke_iwl_device_rts_threshold_retained`.

### 3.120 Gen2 GTK rekey offload in D3 (B25)

**Linux source.** `mvm/d3.c::{iwl_mvm_set_rekey_data,
iwl_mvm_wowlan_config_key_params, iwl_mvm_wowlan_gtk_type_iter,
iwl_mvm_setup_connection_keep, iwl_mvm_gtk_rekey,
iwl_mvm_d3_igtk_bigtk_rekey_add, iwl_mvm_convert_igtk,
iwl_mvm_report_wakeup_reasons}`, `mvm/mac80211.c::iwl_mvm_mac_setup_register`
(`WIPHY_FLAG_SUPPORTS_EXT_KEK_KCK`, `WIPHY_WOWLAN_SUPPORTS_GTK_REKEY |
GTK_REKEY_FAILURE`), mac80211 `key.c::ieee80211_gtk_rekey_add`, nl80211
`nl80211_set_rekey_data`. Code: `mvm_d3.rs` (wire), `mvm_d3_keys.rs`
(RSNA handoff/adoption), `mvm_wowlan.rs`, `mvm_device.rs`; shared
`narf_wireless::GtkRekeyMaterial`, `supports_ext_kek_kck`,
`set_gtk_rekey_material`.

**Gating and advertisement.** `D3Api::rekey` requires LONG_GROUP
`WOWLAN_KEK_KCK_MATERIAL` version 4 (every installed API77 image; v2/v3 are
not implemented). With it the Gen2 device advertises
`supports_gtk_rekey_offload` (`SET_REKEY_OFFLOAD`), `supports_ext_kek_kck`
(Linux: version >= 3; nl80211 then admits a 32-octet KEK / 24-octet KCK),
and WoWLAN `gtk_rekey` + `gtk_rekey_failure`.

**Suspend.** After `WOWLAN_TSC_RSC_PARAM` and before `WOWLAN_CONFIGURATION`
(Linux order) the owner sends `iwl_wowlan_kek_kck_material_cmd_v4`
(96 octets: sta_id, KCK/KEK in 32-octet fields with their lengths, replay
counter LE64, AKM suite type, `STA_KEY_FLG_*` GTK and IGTK ciphers, no
BIGTK) when material exists (`rekey_data.valid`): the in-driver
supplicant's own PTK KCK/KEK and last accepted replay counter (what
wpa_supplicant hands to `SET_REKEY_OFFLOAD`), or for an external
supplicant the `set_gtk_rekey_material` data, used only for the BSS it was
set on. An open BSS sends none. `gtk_rekey_failure` sets
`IWL_WOWLAN_WAKEUP_GTK_REKEY_FAIL`.

**Resume.** `WOWLAN_INFO` v1 GTKs and `igtk[0]` are parsed
(`iwl_mvm_convert_gtk_v3`/`convert_igtk`, IPN from its LE six octets). When
KEK/KCK was handed and firmware reports rekeys, the kept connection adopts
each reported key exactly as `ieee80211_gtk_rekey_add`: cipher and length
from the key at that index (else any GTK; for an IGTK the other index),
identical material skipped (-EALREADY), the GTK's host RX floors from
firmware's per-TID counters for that index, the IGTK into host BIP at its
IPN. No key command is sent (firmware holds the keys; `iwl_mvm_mac_set_key`
returns early in D3). The replaced key's ledger entry stays unretired; new
material already in the retired-key ledger, a missing previous key or
missing counters fail closed into the §3.29 restart. The in-driver
session's replay counter rises to firmware's and
`notify_gtk_rekey` (`cfg80211_gtk_rekey_notify`) reports it. A rekey report
without handed material restarts. A GTK-failure wake reports
`disconnect` + `gtk_rekey_failure` and, as in Linux, keeps the association.

**Not covered.** BIGTK (no beacon protection on Gen2), TKIP
(`WOWLAN_TKIP_PARAM`), KCK_32 (`WIPHY_FLAG_SUPPORTS_EXT_KCK_32` is not set by
Linux either), the EAP-identity/4-way/RF-kill triggers (no shared-contract
fields), iwlwifi.ko (no D3, B29). Tests (unexecuted):
`smoke_mvm_d3_kek_kck_v4_and_reported_igtk_layouts`,
`smoke_mvm_gen2_wowlan_rekey_offload_hands_ptk_and_adopts_firmware_gtk`,
`smoke_mvm_gen2_wowlan_rekey_report_fails_closed_without_offload_or_on_reuse`,
the updated `smoke_mvm_d3_*` admission/limits/info tests, and in
narf-wireless `smoke_nl80211_gtk_rekey_offload` (extended lengths).

### 3.115 IBSS / ad-hoc (B2; Gen3 MLD-API owners, implementation, validation pending)

Linux: mld/iface.c (`FW_MAC_TYPE_IBSS`, `iwl_mld_fill_mac_cmd_ibss`),
mld/link.c (`ibss_bssid_addr`), mld/ap.c (`iwl_mld_start_ap_ibss`),
mld/sta.c (broadcast station at the BSSID, multicast station),
mld/tx.c (`iwl_mld_get_tx_queue_id` for ADHOC), mld/notif.c and
mvm/mac-ctxt.c (`ibss_manager` from BEACON_NOTIFICATION v5/v6,
`tx_last_beacon`), mvm/mld-mac.c (`iwl_mvm_mld_mac_ctxt_cmd_ibss`);
mac80211 ibss.c through `narf_wireless::ibss`.

The Sc/Bz MLD and API89 netdev (`ibss_device.rs`) advertises ADHOC when
the retained AP command consumers are present (`ap_session::supported`).
ADHOC is an alternative role switched while down, like AP and monitor;
it never runs beside another role. JOIN_IBSS selects a matching IBSS from
the scan cache, else creates one (random locally administered BSSID, or
the fixed BSSID). The owner (`ibss_session.rs`) installs the AP-class
emission program (signed host policy plus firmware MCC ACTIVE/non-radar),
replaces the default station MAC/LINK and adds MAC_CONFIG type IBSS with
the GRP|BEACON|PROBE_REQ filter, LINK_CONFIG with the IBSS BSSID, the BSS
basic rates, long slot on 2.4 GHz and non-QoS default EDCA (AIFSN 2). Then
come PHY, link activation, TX power, a BEACON_TEMPLATE built by
`ibss::build_presp` (no TIM), the multicast station and the broadcast
station at the BSSID, each with a queue and a firmware receipt. RX accepts
DATA with no DS bits for our BSSID (or broadcast) and own/group DA, and
delivers it as Ethernet. A frame or beacon from an unknown member queues a
peer (`ieee80211_ibss_rx_no_sta`): STA_CONFIG PEER (AID 0), four AC queues
and TLC. Peers expire after 60 s of silence with a DEAUTH (reason 3), and
leave on a received DEAUTH. Probe Requests are answered only as beacon
sender (BEACON_NOTIFICATION `ibss_mgr_status`; v6 on MLD or with
`IWL_UCODE_TLV_API_SHORT_BEACON_NOTIF`, else v5). Open-system AUTH seq 1
gets seq 2. A beacon of another BSSID with our SSID and a TSF later than
the local descriptor TSF (`tsf_on_air_rise`, rate_n_flags v2/v3) is merged
into by a transport restart and rejoin. TX: unicast to a peer on its AC
queue (QoS for WMM peers), group frames on the multicast queue at the
lowest basic rate, unknown unicast on the broadcast queue. Leave, DOWN,
source/policy loss and firmware failure use the ordinary transport stop.
GET_STATION lists peers; NEW/DEL_STATION events follow peer add/remove.

Not covered: IBSS_RSN (privacy/control port refused), static WEP,
HT/VHT IBSS (`NL80211_FEATURE_HT_IBSS`/`VHT_IBSS` unadvertised), merge
scans off the joined channel, IBSS CSA/DFS, more than 8 peers, and
`iwlwifi.ko` (built-in only, like AP). Gen2/API77 is §3.151. Tests (unexecuted):
`drivers/wireless/iwlwifi/ibss` layouts, `wireless/ibss` protocol and
JOIN_IBSS contract.

### 3.116 PTP hardware clock over GP2 (B18, part; Gen2 and Gen3; implementation, validation pending)

Linux: mld/ptp.c and mvm/ptp.c (`iwl_*_ptp_init`, `_gettime`, `_adjtime`,
`_adjfine`, `_get_adj_time`, `_update_new_read`, the hourly wrap work), and
`iwl_base_params.gp2_reg_addr` (cfg/22000.c 0xa02c68; ax210/bz/sc 0xd02c68).

Every published Gen2 (AX200/AX201) and Gen3 (AX210/AX211/AX411, Bz, Sc)
netdev registers one `narf_time::phc` clock ("iwlwifi-PTP"), as Linux does
unconditionally at op-mode start. `read_ns` reads GP2 through
`iwl_read_prph`: the family's MAC access request (Bz-family
BZ_MAC_ACCESS_REQ/MAC_STATUS, otherwise MAC_ACCESS_REQ with
MAC_CLOCK_READY and !GOING_TO_SLEEP), a bounded wake poll, the 20-bit
(22000) or 24-bit (AX210+) PRPH address mask, and release of only the
driver's own request. A 0x5a5a5a5a read is refused. The µs value goes
through Linux's arithmetic: a backwards step under 5 ms is a stale read,
otherwise a wrap of 2^32 µs. `adjtime` accumulates a delta. `adjfine`
folds the delta, the wraps and the old rate into a new scale origin and
sets `scaled_freq = 65536 * 10^6 + scaled_ppm`. `settime` is EOPNOTSUPP;
`max_adj` is 0x7fffffff. A task samples GP2 hourly, and again
every 100 ms while the device is in use, so a wrap is never missed.

A read needs the native State owner. When State is busy, the transport is
stopped, the device is suspended or in D3, or firmware has failed, gettime
returns EIO and adjfine returns EBUSY.

Not covered: `getcrosststamp` (WNM_PLATFORM_PTM_REQUEST_CMD; NARF's
`HardwareClock` has no cross-timestamp hook). `set_hw_timestamp` and the
TM/FTM hardware frame timestamps are §3.154. The module (`iwlwifi.ko`)
registers no clock. Tests (unexecuted):
`drivers/wireless/iwlwifi/ptp`.

### 3.117 MU-MIMO air sniffer (B1; Gen2 and Gen3 monitor, implementation, validation pending)

Linux: mvm/mac80211.c and mld/mac80211.c set
`NL80211_EXT_FEATURE_MU_MIMO_AIR_SNIFFER`. mvm does so for every
`vht_mu_mimo_supported` RF, which in 7.3 includes hr (AX200/AX201) and gf
(AX210/AX211/AX411); mld does so unconditionally (Bz/Sc). On
BSS_CHANGED_MU_GROUPS for a monitor vif the drivers send
UPDATE_MU_GROUPS_CMD (DATA_PATH_GROUP 0x1, `iwl_mu_group_mgmt_cmd`, VER_1:
reserved, membership_status[2], user_position[4]) via
`iwl_mvm_update_mu_groups` / `iwl_mld_update_mu_groups`. mac80211's rules
come from cfg.c `ieee80211_set_mu_mimo_follow`, rx.c
`ieee80211_handle_mu_mimo_mon` and vht.c `ieee80211_process_mu_groups`.

Every monitor-capable netdev advertises the ext feature. SET_INTERFACE
MU_MIMO_GROUP_DATA programs explicit groups and clears following; a group
set with empty membership leaves the vif no longer the MU-MIMO owner.
MU_MIMO_FOLLOW_MAC_ADDR clears membership until a VHT Group ID Management
action frame (category 21, action 1) to that address is captured, then
adopts its membership/position (`monitor_mu.rs`). A changed owned set is
sent on the ordered control slot while the listener runs, and again for
each new listener. Validation is `nl80211_parse_mon_options`: exact
24/6-octet lengths, MONITOR type, ext feature, and reserved bits (byte 0
bit 0, byte 23 bit 7).

Not covered: MU-MIMO group notifications from firmware in station mode
(`iwl_mvm_mu_mimo_grp_notif`; NARF advertises no VHT MU beamformee, B32).
Tests (unexecuted): `drivers/wireless/iwlwifi/monitor`
smoke_iwl_monitor_mu_groups_configure / _follow_frame; `wireless/nl80211`
monitor control case extended.

### 3.121 Gen2 ARP and IPv6 NS offload in D3 (B25)

**Linux source.** `mvm/offloading.c::iwl_mvm_send_proto_offload`
(`disable_offloading = false`, `offload_ns = true` from
`iwl_mvm_wowlan_config`), `mvm/d3.c::iwl_mvm_ipv6_addr_change`, mac80211
`main.c::ieee80211_ifa_changed` (`vif->cfg.arp_addr_list`),
`addrconf_addr_solict_mult`, `fw/api/d3.h` (`iwl_proto_offload_cmd_v4`,
`enum iwl_proto_offloads`). Code: `mvm_d3.rs` (`HostAddresses`,
`proto_offload_v4`), `mvm_wowlan.rs`, `mvm_device.rs::system_suspend`.

**Addresses.** At WoWLAN suspend the Gen2 interface snapshots its
narf_net addresses, as mac80211's notifiers would have recorded them: the
primary IPv4 address (the interface record, else the first `ifaddr`
entry; `arp_addr_list[0]`) and up to 12 IPv6 addresses from the IPv6
registry, each with its tentative state (`Tentative`, and DAD-failed
`Invalid`, as Linux keeps `IFA_F_TENTATIVE` on a DAD failure).

**Command.** PROT_OFFLOAD_CONFIG_CMD v4 (the NEW_NSOFFL_LARGE layout §3.80
already admits, 428 octets): with an IPv4 address `ARP | IPV4_VALID`, the
host address big-endian and the station MAC as ARP MAC; per non-tentative
IPv6 address a target slot (address, NS configuration index) and up to four
NS configurations keyed by solicited-node multicast address
(ff02::1:ffXX:XXXX) with the station MAC as target MAC, addresses sharing a
group sharing one configuration; `IPV6_VALID | NS` when any address is not
tentative; `num_valid_ipv6_addrs` counts the filled slots. As in Linux a
skipped tentative address keeps its slot index, and filling stops at the
fourth distinct solicited-node group. BTM stays as §3.80.

**Not covered.** The source IPv6 address of an NS configuration stays zero
(Linux does not set it); there is no awake-time offload (Linux sends the
command only in D3); iwlwifi.ko (B29). Tests (unexecuted):
`smoke_mvm_d3_proto_offload_v4_arp_and_ns_layout`,
`smoke_mvm_gen2_wowlan_offloads_interface_arp_and_ns_addresses`, and the
updated `smoke_mvm_d3_rsc_offload_and_d3_config_layouts`.

### 3.122 Gen2 WoWLAN net-detect (B25)

**Linux source.** `mvm/d3.c::{__iwl_mvm_suspend, iwl_mvm_netdetect_config,
iwl_mvm_nd_match_info_handler, iwl_mvm_query_netdetect_reasons,
iwl_mvm_query_num_match_chans, iwl_mvm_query_set_freqs, __iwl_mvm_resume}`,
`mvm/mac80211.c::iwl_mvm_mac_setup_register` (`WIPHY_WOWLAN_NET_DETECT`,
`max_nd_match_sets = iwl_umac_scan_get_max_profiles`,
`NL80211_FEATURE_ND_RANDOM_MAC_ADDR`), `mvm/scan.c` (NETDETECT uses the
scheduled-scan command with the same flags), `fw/api/scan.h`
(`iwl_scan_offload_match_info`, `iwl_scan_offload_profile_match` v2). Code:
`mvm_net_detect.rs` (owner), `mvm_d3_device.rs` (interface glue),
`mvm_d3.rs` (`parse_match_info`, `report_net_detect`), `mvm_wowlan.rs`.

**Advertisement.** With the §3.80 D3 surface the Gen2 interface advertises
net-detect with `D3Api::nd_profiles` match sets (8 with
SCAN_OFFLOAD_UPDATE_PROFILES v3, else Linux's 11) and the ND random-address
feature; `wowlan_net_detect_limits` returns the wiphy's scheduled-scan
limits (20 SSIDs, 256-octet IEs, two plans, 65535 s / 254 iterations, NVM
frequencies; cfg80211 parses `nd_config` with them) with that match count.

**Suspend.** `system_suspend` with a retained configuration and no AP
station: with `nd_config`, the station leaves any BSS state, a running
scheduled scan is stopped (`iwl_mvm_scan_stop(SCHED)`), and the retained
Work runs the §3.55 scheduled-scan owner with the request (channels from
its frequencies, else every NVM channel the host policy permits; probes
under the same qualification), then D3_CONFIG_CMD and the 22000 D3
transport. No WOWLAN_CONFIGURATION, patterns or offload command is sent
(Linux sends none for net-detect). Without `nd_config` the ordinary
suspend runs (`__iwl_mvm_suspend` returns 1).

**Resume.** D0I3_END, WOWLAN_INFO, D3_END as §3.80; an
OFFLOAD_MATCH_INFO_NOTIF (SCAN_GROUP 0xfc) received by then gives the
results (notification-based, WOWLAN_INFO v1). Unless a reset is required
the scan is stopped (`iwl_mvm_scan_stop(NETDETECT)`); success leaves the
idle station Configured without a restart, anything else runs the §3.29
restart. The report follows `iwl_mvm_query_netdetect_reasons`: a firmware
reason reports only itself (RF-kill release); no reason and no valid match
is a non-wireless wake; otherwise each matched profile `i` reports match
set `n - i - 1` (the request inverted the SSID order) with the
frequencies its channel bits select from the scan's channel list (none
when the bits outnumber the channels). The report is `WakeReport::
net_detect` (no shared `cfg80211_wowlan_nd_info` event exists).

**Not covered.** Query-based results (`SCAN_OFFLOAD_PROFILES_QUERY_CMD`,
only without WOWLAN_INFO notifications), 6 GHz, iwlwifi.ko (B29). Tests
(unexecuted): `smoke_mvm_d3_net_detect_config_match_info_and_report`,
`smoke_mvm_gen2_wowlan_net_detect_runs_scheduled_scan_in_d3_and_reports_match`,
and the updated `smoke_mvm_d3_*` admission/limits tests.

### 3.123 Gen2 WoWLAN device wakeup / PME (B25)

**Linux source.** `mvm/d3.c::iwl_mvm_set_wakeup` (`.set_wakeup`, mld the
same in `mld/mac80211.c`), cfg80211 `nl80211_set_wowlan` (`rdev_set_wakeup`
when the configuration turns on or off), `drivers/base/power/wakeup.c`
and the PCI PM layer (`pci_prepare_to_sleep` -> `pci_enable_wake` from
`device_may_wakeup`). Code: `mvm_device.rs::set_wowlan`,
`runtime.rs::Authority::set_wakeup`.

**Behaviour.** A SET_WOWLAN that enables or clears the retained
configuration calls `narf_bus::wakeup::device_set_wakeup_enable` on the
function's current PCI authority, ignoring the result as Linux does
(-EINVAL without the PM capability's wake support). The PCI core then arms
PME for the D3 the WoWLAN suspend enters; the driver itself writes no PM
register.

**Deliberate difference.** Linux registers `wiphy->wowlan` only when
`device_can_wakeup(trans->dev)`; NARF keeps the §3.80 firmware/transport
gate alone, so a function without PM wake capability still advertises
WoWLAN (the wake is then not armed by the PCI layer). Linux's
`iwl_pcie_set_pwr` VAUX selection for D3cold PME is not ported. Test
(unexecuted): `smoke_mvm_gen2_wowlan_set_wakeup_follows_configuration`.


### 3.124 Gen3 WoWLAN D3 transport: Sx doorbell handshake (B26)

**Linux source.** `pcie/gen1_2/trans.c::{iwl_trans_pcie_d3_suspend,
iwl_trans_pcie_d3_resume, iwl_pcie_d3_handshake,
iwl_pcie_d3_complete_suspend, iwl_pcie_gen1_2_activate_nic,
iwl_pcie_conf_msix_hw}`, `pcie/gen1_2/rx.c::iwl_pcie_irq_msix_handler`
(Sx branch), `iwl-prph.h`/`iwl-csr.h`. Code: `runtime_d3.rs`.

**Behaviour.** `Hardware::d3_suspend`/`d3_resume` (now async) serve the
22000 path of §3.80 unchanged and add AX210 and Bz/Sc
(`gen3_d3_transport`). Suspend sets `CSR_HW_IF_CONFIG_REG_PERSISTENCE`, runs
the Sx handshake, then masks interrupts and clears MAC_ACCESS_REQ/INIT_DONE
(Bz: BZ_MAC_ACCESS_REQ bit 21 and MAC_INIT bit 6). Resume sets the access
request, activates the NIC (INIT_DONE then MAC_CLOCK_READY; Bz:
BZ_MAC_ACCESS_REQ|MAC_INIT then MAC_STATUS, 25 ms), rewrites
`UREG_CHICK_MSIX_ENABLE` and the MSI-X cause tables, fails on
`CSR_RESET_REG_FLAG_NEVO_RESET`, and ends with the resume handshake. The
handshake writes `UREG_DOORBELL_TO_ISR6` (UMAC offset 0x300000, SUSPEND bit
18 / RESUME bit 19) on AX210 or `CSR_IPC_SLEEP_CONTROL` (3 / 0) on Bz and
later, then waits up to 2 s for `MSIX_HW_INT_CAUSES_REG_WAKEUP` with
`prph_info->sleep_notif` 0xD3 or 0xD0 (either completes, as in Linux); a
firmware-error cause is `IWL_SX_ERROR`, a missing answer a timeout, and both
fail the transport. RX keeps draining during the wait and RF-kill causes
are still reported. `iwl_pcie_set_pwr` is a no-op without APMG on these
families.

**Deliberate difference.** Linux releases `CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ`
at the end of resume because its runtime takes MAC access on demand; this
transport holds the request while it runs (`Hardware::start`), so AX210+
keeps it after resume (22000 keeps the Linux release of §3.80).

**Not covered.** `reset == true` (non-unified images) and the MSI (non-MSI-X)
ICT path. No family advertises WoWLAN from this section alone (§3.125).
Tests (unexecuted): `smoke_iwl_d3_ax210_doorbell_suspend_and_resume`,
`smoke_iwl_d3_bz_sleep_control_suspend_and_resume`,
`smoke_iwl_d3_handshake_errors_fail_the_transport`
(`drivers/wireless/iwlwifi/d3`).

### 3.130 CSME/AMT link sharing: MEI host stack (B24)

Linux `drivers/misc/mei/` (hw-me.c, hbm.c, client.c, bus.c, init.c). The
HECI driver predates this work (`narf-drivers-platform` `mei.rs`: link
reset, HBM 2.2, enumeration, connect, flow control, framed send/receive,
GSC proxy and HDCP clients). Added for iwlmei: the capability message
between start and enumeration from HBM 2.2 on (client DMA requested; VT and
GSC headers are never requested because NARF refuses extended headers),
`MEI_HBM_CLIENT_DMA_MAP/UNMAP` on a linked, unconnected host client
(`cl_link` / `cl_dma_map` / `cl_connect_linked` / `cl_dma_unmap`, with
`mei_cldev_disable` keeping a mapped client linked),
`mei_cldev_recv_nonblock`, an MSI vector whose handler acknowledges `H_IS`
and wakes async waiters (`wait_event`; without MSI the Linux polling
cadence 100..500 ms), and an MEI client bus (`mei_bus.rs`: drivers bind
by UUID, removed before suspend, re-probed after resume). New IDs: CMP-V
`a3ba` (PCH12) and NVL-H `d370` (PCH15). x86_64 only (`cfg(target_arch)`
on the module, as before).

- **Not covered.** Nova Lake S `6e68` (needs `MEI_ME_PCH22_IOE_CFG`'s
  quirk). The display 9-11 PCHs (Ice Lake `34e0`, Jasper Lake `4de0`, ...)
  stay claimed only under `narf.intel.hdcp=1`, so AX201-on-Ice-Lake CSME
  sharing needs that option. Synchronous client waits still poll; the
  GSC proxy and HDCP clients keep their direct bind calls. Suspend removes
  the client drivers with the link still enabled (Linux marks it powering
  down first). D0i3 is not used.

### 3.131 CSME/AMT link sharing: the iwlmei SAP client (B24)

Linux `iwlwifi/mei/` (main.c, net.c, sap.h, iwl-mei.h), as the new crate
`narf-drivers-wireless-iwlmei` (its own spec). The MEI WLAN client
(`13280904-7792-4fcb-a1aa-5e70cbb1e865`) maps the shared area with buffer
id 1 (SAP v4 size first, then v3, three tries 100 ms apart), connects,
sends `SAP_ME_MSG_START`; `START_OK` of the exact size and version brings
SAP up. All `main.c` CSME notifications and host messages, the
CHECK_SHARED_AREA throttle (100 ms), the 60 s ownership retake, PLDR
request/ack/end, NVM, the `net.c` RX filters (Ethernet, ARP, IPv4
TCP/UDP flex, ICMP, ICMPv6-in-IPv4; IPv6 passes as in Linux) and the
DHCP TX copy (`SAP_MSG_CB_DATA_PACKET`, filter bit 30) are ported. One
task per bind receives (`iwl_mei_rx`) and runs the delayed work; it wakes
on the HECI interrupt or on work the RX filter queued.

- **Not covered.** debugfs; tracepoints. Linux's `compare_ether_header`
  in the multicast Ethernet filter compares 14 bytes and is kept as is.

### 3.132 CSME/AMT link sharing: iwlwifi hooks (B24, Gen2 and AX210)

Linux mvm's `iwl_mvm_mei_*` call sites, in `iwlwifi/mei.rs` (built-in
only). mvm families only: every transport hook is skipped for the Bz
completion format (Linux mld has no iwlmei). One device registers
(`iwl_mei_register` before its first start; `mvm->mei_registered`).

- **Start / stop.** `Hardware::start` asks for ownership first
  (`iwl_mvm_mei_get_ownership`, 500 ms; a refusal fails the start, as
  `iwl_mvm_mac_start` does), then reports the device up with its MAC
  (`iwl_mei_set_nic_info`, `iwl_mvm_mei_device_state(true)`, radio state);
  `Hardware::fail` (every stop and suspend) reports it down, which confirms
  a pending CSME takeover.
- **Prepare card.** Gen2's WAKE_ME loop and AX210's NIC_READY wait fail
  with "owned by CSME" while SAP is connected (`trans->csme_own`).
- **RF-kill.** CSME's "not owner" block (`iwl_mvm_mei_rfkill`, also on
  `nic_stolen`) is ORed into the wiphy hard block; switch changes go to
  CSME (`iwl_mvm_mei_set_sw_rfkill_state`, software state reported clear).
- **Netdev and data.** Station netdev registration sets CSME's netdev
  (frames CSME sends enter the station TX path); each received Ethernet
  frame passes `iwl_mei_rx_handler` before the stack (Consumed frames are
  dropped); each transmitted frame is offered to the DHCP copy.
- **Association.** Carrier up after association or roam (Gen3) and port
  admission (Gen2) send `HOST_LINK_UP` with SSID, BSSID, channel, pairwise
  cipher and AKM mapped as `iwl_mvm_mei_host_associated` maps them (no
  message for unsupported suites or an external supplicant); carrier
  loss / port retirement sends `HOST_LINK_DOWN`.
- **Regulatory.** AX210 MCC_UPDATE results go to CSME
  (`iwl_mei_set_country_code`); an enabled BIOS SAR profile's first ten
  per-chain values go with `iwl_mei_set_power_limit` (mvm layout).
- **Not covered.** Booting while CSME owns the NIC: §3.183 (deferred
  start; registration from CSME's NVM is not done). The
  CSME-limited scan (`iwl_mvm_mei_limited_scan`, scan-result filter), the
  roaming-forbidden vendor event and `get_csme_conn_info` vendor command
  (NARF has no vendor commands), product reset / PLDR (NARF has no
  product-reset path, so `iwl_mei_pldr_req` / `alive_notif` are unused),
  Gen2 MCC (the Gen2 station queries `ZZ` only), user SW RF-kill to CSME,
  and the loadable `iwlwifi.ko` (no iwlmei, Linux `!CONFIG_IWLMEI`).
  Untested on hardware with AMT.

### 3.89 TKIP and WEP through the external supplicant (B6)

**Linux source.** mvm/mac80211.c `__iwl_mvm_mac_set_key` (station TKIP:
`PUT_MIC_SPACE` on gen2; station WEP in firmware), mvm/sta.c
`iwl_mvm_set_sta_key`/`iwl_mvm_send_sta_key` (ADD_STA_KEY TKIP and WEP,
WEP installed as multicast and unicast at one offset), mvm/mld-key.c
`iwl_mvm_mld_send_key`/`iwl_mvm_get_sec_flags` (AX210 SEC_KEY_CMD),
mld/mac80211.c `iwl_mld_set_key_add` (Bz/Sc: TKIP in firmware, WEP
-EOPNOTSUPP so mac80211 runs it), mld/key.c `iwl_mld_add_key_to_fw`,
mvm/rxmq.c `iwl_mvm_rx_crypto`, mld/rx.c `iwl_mld_rx_crypto`; mac80211
mlme.c `ieee80211_mgd_assoc` (legacy connection for TKIP/WEP), tkip.c
`ieee80211_tkip_decrypt_data`, wpa.c `ieee80211_tx_h_michael_mic_add` /
`ieee80211_rx_h_michael_mic_verify`, wep.c, cfg.c
`ieee80211_config_default_key`. Code: `frame_api_legacy.rs`,
`external_sme.rs`, `connection_external.rs` (Gen3), `mvm_external.rs` and
`mvm_security.rs` (Gen2), `sc_security.rs`.

**Advertised.** With the external-supplicant path (§3.82: Gen3; Gen2 with
the `wpa2` key contract) the wiphy lists WEP-40, WEP-104 and TKIP ahead of
CCMP in Linux order. The in-driver PSK/SAE owner still never negotiates
them. iwlwifi.ko lists them the same way since §3.170.

**Association.** The supplicant's RSNE may name TKIP (pairwise and/or
group); a WPA vendor element (WPA1) or Privacy alone (WEP) also make an
external join, the element going out as given (shared
`SmeRsna::External` admits them). MFP needs an RSNE. A TKIP or WEP
pairwise cipher associates without HT/VHT/HE/EHT, as mac80211 does: Gen3
`prepare_links` clears the local HT/VHT/HE/EHT PHY, Gen2 does not select
its HT offer. Over userspace MLME (§3.83) the owner was prepared at
AUTHENTICATE; a TKIP/WEP ASSOCIATE after a non-legacy prep is
-EOPNOTSUPP (mac80211 re-preps). A mixed BSS (CCMP pairwise, TKIP group)
keeps HT.

**Keys.** NEW_KEY TKIP (32 octets, nl80211 order: TK, TX and RX Michael
keys) at PTK index 0 or GTK 1..=3; WEP-40/104 at group index 0..=3 or as a
pairwise key at 0. SET_KEY's default key (new
`WirelessNetIface::set_default_key`) selects the WEP TX key. Gen3
SEC_KEY_CMD: TKIP CIPHER_TKIP (3) with the key and the RX/TX Michael keys
at 48/56; WEP (AX210) CIPHER_WEP (1, KEY_SIZE for WEP-104) at key + 3,
multicast without NO_TX then MCAST toggled for the unicast copy (REMOVE
both); Bz/Sc keep WEP on the host. Gen2 ADD_STA_KEY v2/v3: TKIP (3) with
tx/rx Michael keys at 60/52 and the RX TSC low octet first (v2 hole);
WEP (1, WEP_13BYTES) at key + 3, multicast and unicast at one offset. WEP
keys bypass the retired-key ledger (static, no packet number).

**Transmit.** A TKIP TX key appends the 8-octet Michael MIC space
(firmware inserts IV and MIC). Firmware WEP needs nothing on the new TX
API. Bz/Sc host WEP inserts the IV (`ieee80211_wep_get_iv`, weak IVs
skipped) and RC4-encrypts body and CRC-32 ICV, sent with
`IWL_TX_FLAGS_ENCRYPT_DIS`. No A-MSDU under a TKIP/WEP TX key.

**Receive.** SEC_TKIP needs ICV_OK (and TTAK_OK before
`IWL_UCODE_TLV_API_DEPRECATE_TTAK`, Gen2); the TSC from the IV is checked
per key and TID like a PN and updated only after the Michael check;
`!MIC_OK` is a Michael MIC failure; without `FH_RSCSR_RADA_EN` the host
strips the ICV and verifies Michael with the RX key. A failure drops the
frame and is reported as NL80211_CMD_MICHAEL_MIC_FAILURE (group for a
group-addressed A1, with the key index); countermeasures are the
supplicant's. SEC_WEP needs ICV_OK (ICV stripped unless RADA). An
undecrypted Protected frame whose index has a host WEP key is RC4/CRC-32
decrypted (Bz/Sc).

**Not covered.** Software TKIP (Linux falls back to it before
DEPRECATE_TTAK; such frames are dropped), TKIP/WEP on AP, P2P GO and
IBSS, Shared Key authentication (AUTHENTICATE validates and ignores the
WEP key), WEP pairwise keys at an index other than 0, the BA-released
Gen2 copy's RADA bit (assumed set), iwlwifi.ko. Tests (unexecuted):
`smoke_iwl_tkip_rx_firmware_mic_and_tsc_replay`,
`smoke_iwl_tkip_rx_host_michael_without_rada`,
`smoke_iwl_wep_host_crypto_and_firmware_rx`,
`smoke_iwl_ext_tkip_and_wep_joins_and_keys`,
`smoke_iwl_sec_key_cmd_tkip_wep_layout_matches_linux`,
`smoke_gen2_sta_key_tkip_wep_layout_matches_linux`, narf-wireless
`smoke_shared_join_external_wep_and_wpa`.

### 3.118 TDLS (B3; Gen3 MLD-API station owner, implementation, validation pending)

Linux: mac80211 tdls.c (`ieee80211_tdls_mgmt`, `ieee80211_tdls_oper`,
`ieee80211_tdls_build_mgmt_packet_data` and its IE helpers,
`ieee80211_tdls_peer_del_work`), cfg.c (`ieee80211_add_station` /
`ieee80211_change_station` for `WLAN_STA_TDLS_PEER`), tx.c
(`ieee80211_lookup_ra_sta`, `ieee80211_build_hdr`), rx.c (no-DS data of
a TDLS peer); cfg80211 nl80211.c (`nl80211_tdls_mgmt`,
`nl80211_tdls_oper`, `nl80211_new_station` / `nl80211_set_station_tdls`,
`cfg80211_check_station_change`, `cfg80211_tdls_oper_request`);
mld/mac80211.c (`iwl_mld_move_sta_state_up/_down` with `sta->tdls`,
`IWL_TDLS_STA_COUNT`, `iwl_mld_mac80211_mgd_protect_tdls_discover`),
mld/sta.c (`iwl_mld_add_modify_sta_cmd`), mvm/mac80211.c
(`IWL_UCODE_TLV_CAPA_TDLS_SUPPORT`), mvm/tdls.c
(`iwl_mvm_recalc_tdls_state`, `iwl_mvm_mac_mgd_protect_tdls_discover`).

`narf_wireless::tdls` holds the mac80211 rules: the peer table (add:
associated, unicast, not our address, -EEXIST, the driver bound; change:
only AUTHORIZED/WME while in setup, rates required to authorize, an
authorized peer refuses changes), the single concurrent setup peer with
the 15 s `TDLS_PEER_SETUP_TIMEOUT`, ENABLE/DISABLE_LINK, the initiator
inference, and the frame builder: setup request/response/confirm,
teardown and discovery request as ETH_P_TDLS Ethernet frames (setup at
AC_BK, others AC_VI; the direct path only to an enabled link), the
discovery response as a public action frame. Elements follow mac80211's
order with wpa_supplicant's IEs split in (`ieee80211_ie_split`): rates,
extended rates, Supported Channels (regulatory active 20 MHz channels plus
the BSS channel), Extended Capabilities (TDLS support only), WMM info,
Supported Operating Classes, Link Identifier; the confirm carries the BSS
EDCA as a WMM Parameter element for a WMM peer. nl80211 advertises
`NL80211_ATTR_TDLS_SUPPORT` + `TDLS_EXTERNAL_SETUP` and TDLS_MGMT/TDLS_OPER
(plus NEW/SET_STATION) when the driver's `supports_tdls()` is true, routes
TDLS-peer NEW_STATION/SET_STATION of a station interface and a NEW_KEY /
DEL_KEY naming a non-AP peer (the TPK) to `WirelessNetIface::tdls`.

The Gen3 netdev (Sc/Bz unconditionally, AX210 API89 with TDLS_SUPPORT)
answers requests synchronously (`tdls.rs` `Control`) and its worker
applies the ordered actions on the connection (`connection_tdls.rs`):
NEW_STATION adds STA_CONFIG STATION_TYPE_PEER on link 0 (MFP until
authorized, ids 1..4) with four AC queues; authorization re-sends
STA_CONFIG with the AID and TLC with the peer's legacy rates; the TPK is
SEC_KEY_CMD for that station's mask; DISABLE_LINK, the setup timeout and
disassociation flush and remove queues, key and station. A discovery
request first sends SESSION_PROTECTION_CMD for 2 x DTIM x beacon interval
TU. Data to an enabled peer is sent directly (DA SA BSSID, QoS for a WMM
peer, protected once keyed); non-setup frames to a peer in setup are
dropped. No-DS data from an authorized peer to us is delivered with a
per-TID, per-RX-queue PN check. While a peer exists, MAC power drops PM
and SMPS resolves to off.

Not covered: HT/VHT/HE/EHT TDLS links (no PHY capability elements are
built, links run legacy rates; `TDLS_WIDER_BW` is not claimed), BA
sessions with a peer, TDLS channel switch (`NL80211_FEATURE_TDLS_CHANNEL_SWITCH`
unadvertised), buffer STA / peer PSM, U-APSD toward a peer, TDLS beside MLO
links or on a P2P client, a teardown re-sent through the AP after a missing
ACK, discovery responses to non-peers (dropped, as mvm/mld have no queue
for them), waiting for the session-protection start notification, and `iwlwifi.ko`.
Gen2/API77 is §3.152. The discovery protection duration is
`MSEC_TO_TU(2 * dtim_period * beacon_int)`, as both op-modes convert it. Tests (unexecuted):
`wireless/tdls` (frame layouts, peer state machine, IE split / operating
class, SET_STATION contract), `drivers/wireless/iwlwifi/tdls` (STA_CONFIG and
session protection, admission/action order, direct data path).

### 3.125 Gen3 WoWLAN: AX210 API89 (mvm) and Bz/Sc (mld) (B26)

**Linux source.** `mvm/d3.c` (shared with AX200, §3.80) for AX210/AX211/AX411
API89: `__iwl_mvm_suspend`, `iwl_mvm_wowlan_config`,
`iwl_mvm_wowlan_config_key_params`, `iwl_mvm_parse_wowlan_info_notif_v3`,
`iwl_mvm_resume_firmware` (no D0I3_END above 22000),
`iwl_mvm_query_wakeup_reasons`, `iwl_mvm_setup_connection_keep`,
`iwl_mvm_gtk_rekey`; `mld/d3.c` for Bz/BE200 and Sc/BE211:
`iwl_mld_wowlan_suspend/config`, `iwl_mld_set_wowlan_config_cmd`,
`iwl_mld_suspend_send_security_cmds`, `iwl_mld_send_proto_offload` (BTM
always), `iwl_mld_handle_wowlan_info_notif` (v5 converted, v6),
`iwl_mld_handle_rsc_notif`/`iwl_mld_process_rsc_notification`,
`iwl_mld_wowlan_resume`, `iwl_mld_process_wowlan_status`,
`iwl_mld_add_all_rekeys`; `mld/mac80211.c::iwl_mld_suspend/resume`,
`iwl_mld_set_wakeup`. Code: `mld_d3.rs` (wire), `connection_wowlan.rs`
(conversation), `mld_wowlan_device.rs` (interface glue), §3.124 transport;
reuses the `mvm_d3.rs` helpers.

**Admission and advertisement.** `mld_d3::Api::admit` runs at registration on
an AX210+ D3 transport, with the op-mode Linux uses (`is_mvm89`: mvm, else
mld). Both require capability 17, WOWLAN_PATTERNS 3 with API 53,
WOWLAN_TSC_RSC_PARAM 5, PROT_OFFLOAD_CONFIG 4 with NEW_NSOFFL_LARGE,
D3_CONFIG 4, WAKE_PKT 1 and D3_END 1 notifications. mvm requires
WOWLAN_CONFIGURATION 6 and WOWLAN_INFO 3 (ty/so/ma -89); mld requires
WOWLAN_CONFIGURATION 7, WOWLAN_INFO 5 (bz c103) or 6 (sc c107) and admits
RSC_NOTIF (DATA_PATH_GROUP 0xf1) version 1. Anything else leaves WoWLAN
unadvertised. With KEK/KCK v4 the interface advertises GTK rekey offload and
`EXT_KEK_KCK`. `wowlan_support` is the §3.80 surface (disconnect, magic
packet, 20 patterns of 16..128 octets, GTK rekey + failure) without
net-detect; SET_WOWLAN re-validates (net-detect refused) and a change of
enablement calls `device_set_wakeup_enable` (§3.123).

**Suspend.** `Device::system_suspend` with a configuration and an authorized
station (an MLD association only on its association link, §3.166; no P2P
client, at most two GTKs, no scheduled scan) drains TX, then sends (mvm) RSC/TSC v5, KEK/KCK v4,
WOWLAN_CONFIGURATION v6 with the host QoS sequence for every TID, or (mld)
WOWLAN_CONFIGURATION v7 first, RSC/TSC, KEK/KCK; then patterns, protocol
offload (ARP/NS as §3.121; mld always sets BTM) and D3_CONFIG (mvm: 10 s
minimum sleep; mld: zeroed). PTK floors are the maximum over all RX queues,
the non-QoS slot folded into TID 0. The transport enters D3; the pump stops
touching it, the carrier and BSSID stay. Otherwise the ordinary suspend runs
(Linux returns 1); a failure aborts the suspend and repairs the transport.

**Resume.** The transport resumes with the doorbell (no D0I3_END), then
WOWLAN_INFO, the wake packet when a packet reason is set, and D3_END within
333 ms. Counters: mvm raises every RX queue's PTK/GTK floors from
`gtk[0].sc`; mld takes each RSC_NOTIF on the queue it arrived on (also
handled whenever one arrives later); floors only rise. The TID 0 sequence
continues after firmware's last-used value (v5+: `qos_seq` of
`tid_offloaded_tx`, which must be 0) and the TID 0 queue advances by the
frames firmware sent (`iwl_trans_set_q_ptrs`, relative; mvm counts from the
handed sequence, mld from the host's last TID 0 frame, tracked per frame
because v7 carries no sequence). The connection is kept unless D3_END
requires a reset, a missed-beacon/deauth/ucode-error reason (mld: also GTK
rekey failure) is set, the station id differs, a counter or move is not
representable, or a rekey cannot be adopted. Firmware rekeys are adopted
without key commands (firmware holds them; `iwl_mvm_mac_set_key` returns in
D3): the cipher/length of the key at that index, identical material skipped,
the key history refusing reused material, GTK floors from firmware's counters
(mvm required; mld from queue 0's RSC_NOTIF, else zero as Linux), the IGTK
into host BIP at its IPN (v6 OLD_KEY only raises the IPN), under a closed
and reopened receive epoch; the supplicant replay counter rises and
`notify_gtk_rekey` reports it. A kept station restarts its beacon monitor;
anything else runs the full restart and reports the disconnection.

**Not covered.** Net-detect is §3.181; MLO WoWLAN is §3.166, BIGTK (beacon protection is not supported; a reported BIGTK rekey
restarts), mld fast resume without WoWLAN (`iwl_mld_no_wowlan_suspend`),
the D3 power/beacon-filter updates (as §3.80), RF-kill/EAP/4-way triggers,
`device_can_wakeup` gating (§3.123), iwlwifi.ko (no D3: B29). The mld TID 0
continuation assumes firmware continues the sequence of the host's last TID 0
frame; a value outside the TX ring restarts. Reset-required D3_END restarts
(Linux keeps unified d0i3-first images without restart). Tests (unexecuted):
`smoke_mld_d3_admits_exact_api89_bz_and_sc_versions`,
`smoke_mld_d3_configuration_v7_layout`, `smoke_mld_d3_info_v3_v5_v6_layouts`,
`smoke_mld_d3_rsc_notification_layout` (`drivers/wireless/iwlwifi/d3`);
`smoke_gen3_wowlan_api89_magic_wake_keeps_association_and_counters`,
`smoke_gen3_wowlan_bz_mld_order_rsc_notif_and_keep`,
`smoke_gen3_wowlan_disconnect_wake_restarts`,
`smoke_gen3_wowlan_idle_station_takes_the_ordinary_suspend`
(`drivers/wireless/iwlwifi/gen3/wowlan`).


### 3.119 Peer measurement / FTM initiator (B17; AX200/AX201 API77 and AX210 API89, implementation, validation pending)

Linux: cfg80211 pmsr.c (`nl80211_pmsr_start`, `pmsr_parse_peer`,
`pmsr_parse_ftm`, `cfg80211_pmsr_report`, `cfg80211_pmsr_complete`,
`cfg80211_release_pmsr`, `cfg80211_pmsr_wdev_down`), nl80211.c
(`nl80211_send_pmsr_capa`, the PMSR policies, `nl80211_parse_random_mac`,
`nl80211_parse_chandef`); mvm/mac80211.c (`iwl_mvm_pmsr_capa`,
`iwl_mvm_start_pmsr`, `iwl_mvm_abort_pmsr`), mvm/ftm-initiator.c
(`iwl_mvm_ftm_start` and its v7..v14 builders, `iwl_mvm_ftm_abort`,
`iwl_mvm_ftm_range_resp`, `iwl_mvm_ftm_lc_notif`, `iwl_mvm_ftm_restart`,
`iwl_mvm_ftm_get_host_time`), mvm/ops.c (`cmd_ver.range_resp`).

`narf_wireless::pmsr` is the `cfg80211_pmsr_*` model; nl80211 parses
NL80211_CMD_PEER_MEASUREMENT_START (131, `GENL_UNS_ADMIN_PERM`, wdev up)
in pmsr.c's order and errnos: the peer count against `max_peers`, TIMEOUT
(min 1), MAC/MAC_MASK only with `randomize_mac_addr`, per peer ADDR, the
CHAN chandef (`cfg80211_chandef_valid`), REQ DATA with exactly one FTM
nest, the advertised bandwidths/preambles, ASAP/non-ASAP, LCI/civic
(-EOPNOTSUPP), TB/NTB (HE only, not both), the 15/3/31 defaults and
limits, LMR feedback and BSS colour only for non-EDCA ranging. PD
requests, RSTA ranging and the per-role peer limits have no modelled
capability and are refused as on a wiphy without them. GET_WIPHY carries
the NL80211_ATTR_PEER_MEASUREMENTS capability nest and lists the command.
A started request is kept with the sender's port id; the ACK (with the
cookie in the extended ACK) is deferred until the driver's `start_pmsr`
returns, as cfg80211 returns `rdev_start_pmsr`'s result. RESULT (132) and
COMPLETE (133) are unicast to that port (`genlmsg_unicast`; the netlink
unicast and NETLINK_URELEASE support already existed, net spec unchanged).
The socket's release, NETDEV_GOING_DOWN and unregistration abort the
request at the driver (`abort_pmsr`) without a completion.

The Gen2 netdev (AX200/AX201) and the Gen3 netdev on the mvm-driven AX210
(API89) advertise `iwl_mvm_pmsr_capa` (5 peers, AP TSF, random MAC, ASAP
and non-ASAP, LCI/civic, TB/NTB, 20_NOHT/20/40/80/160, legacy/HT/VHT/HE)
with
`IWL_UCODE_TLV_CAPA_FTM_CALIBRATED`, `IWL_UCODE_TLV_API_FTM_NEW_RANGE_REQ`,
a known TOF_RANGE_REQ_CMD version (7, 8, 9/10, 11, 12, 13, 14/15; an
absent version is Linux's v7) and range response 6..9. Bz/Sc are not
advertised: Linux mld sets no `pmsr_capa`; neither is Gen2 under the
signed TX qualification (§3.11 has no FTM emission program). Targets must
be NVM-listed channels. A managed netdev measures while idle (Gen3 recovers
the firmware as its scan path does; Gen2 in the Configured phase) or
associated (Gen2 DataPrepared)
(range BSSID, TSF MAC 0 and the AP station 0 for the BSS peer, PMF for
non-EDCA ranging with MFP; other peers IWL_INVALID_STA where Linux leaves
the field unwritten). TOF_RANGE_REQ_CMD (LOCATION_GROUP 0x8/0x0) follows
the version's layout (TOF bandwidth enum for v7, format/bandwidth byte
from v8, 160 MHz from v13, NDP parameters from v12, band/BSS colour/NTB
timing from v13, the v14 entry order) and its status maps to -EBUSY/-EIO.
TOF_RANGE_RESPONSE_NOTIF (0xff) of the exact advertised size, the request
id and peer count are checked; each entry becomes a result (success,
timeout, no-response, busy with its refusal period, unspecified), with the
per-peer burst index, RSSI, RTT/variance/spread, the start TSF, the GP2
timestamp converted to boottime, and LCI/civic Measurement Reports from
TOF_LC_NOTIF (0xfc); the last report completes. Abort sends
TOF_RANGE_ABORT_CMD (0x2; Gen2 as an owner operation, skipped when the
control slot is busy). A stop, repair, recovery, suspend or terminal
failure reports every peer failed and completes (`iwl_mvm_ftm_restart`).
Gen2 runs start/abort as ordered owner operations and filters
LOCATION_GROUP notifications before the idle clear / station receive;
Gen3 filters them ahead of the station / AP consumers.
Reports are flushed outside the native owner lock.

Not covered: the pre-NEW_RANGE_REQ v5 layout (the responder is §3.150),
6 GHz targets on Gen2, a scan or join beside a running measurement (both
generations refuse it with -EBUSY: their scan owners drain or reset the
firmware's notifications),
secure (PASN) ranging and RTT smoothing (debugfs/vendor only and compiled
out in Linux), measurement on AP/P2P/IBSS/monitor roles of the netdev,
host NO_IR admission of the off-channel FTM frames (the firmware schedules
them under its MCC, as in Linux), MLO, and `iwlwifi.ko`. Tests
(unexecuted): `wireless/pmsr` (start parse contract, capability and result
nests, release/complete/wdev-down list), `drivers/wireless/iwlwifi/ftm`
(TOF_RANGE_REQ_CMD layouts v7..v15, firmware gating and status, range
response / LC notification reports, GP2 wrap).

### 3.160 Negotiated TID-to-link mapping (B27, Sc/Bz MLD; implementation, validation pending)

**Linux source.** mac80211 `mlme.c` `ieee80211_req_neg_ttlm`,
`ieee80211_send_neg_ttlm_req`/`_res`, `ieee80211_neg_ttlm_add_suggested_map`,
`ieee80211_parse_neg_ttlm`, `ieee80211_process_neg_ttlm_req`/`_res`,
`ieee80211_process_ttlm_teardown`, `ieee80211_apply_neg_ttlm`,
`ieee80211_ttlm_set_links`, `ieee80211_neg_ttlm_timeout_work`; `rx.c`
`ieee80211_rx_h_action` (Protected EHT sizes); cfg80211 `nl80211_set_ttlm`;
mld `mac80211.c` `iwl_mld_can_neg_ttlm` and `IWL_MLD_CAPA_OPS`. Code:
`sc_ttlm_neg.rs` (engine), `connection_ttlm.rs` (transport),
`mlo_requests.rs` (nl80211 request), narf-wireless `nl80211/mlo.rs`.

**Transport.** Protected EHT Action frames (category 37) from the AP MLD
pass the existing robust unicast admission (CCMP under PMF, advancing PN)
and, on an MLD association, TTLM request (>= 3 octets), response (>= 5)
and teardown (>= 2) bodies are queued; other Protected EHT actions are
dropped. Replies go out as protected unicast action frames on the
management queue, as SA Query and Block Ack responses do. No firmware
command exists for TTLM: iwl mld ignores BSS_CHANGED_MLD_TTLM and the
mapping acts through the active and dormant links.

**Rules.** A negotiated element has no switch time or expected duration;
a default-map element maps every TID to the valid links; DOWN, UP and BOTH
elements fill their directions. An AP request is answered SUCCESS when it
has one BOTH element (or a DOWN and an UP), maps only valid links and
`iwl_mld_can_neg_ttlm` accepts (one link set for every TID and direction),
else DENIED_TID_TO_LINK_MAPPING (133). An accepted mapping is applied
(`ieee80211_apply_neg_ttlm`): valid, non-dormant links outside it are
suspended (dormant), the active set keeps its mapped links or the lowest
usable one, applied by maintenance; no usable link disconnects (after the
response). An AP teardown releases the suspended links. A later
negotiated or advertised switch discards the mapping in effect
(`ieee80211_ttlm_set_links`; the former advertised-path guard that kept a
negotiated map was removed). The station request
(SET_TID_TO_LINK_MAPPING) is -EINVAL unless the AP MLD's response Basic
MLE advertised TTLM negotiation, the maps are inside the valid links and
`iwl_mld_can_neg_ttlm` accepts; it is applied first, sent with the next
dialog token, and a 200 ms timeout disconnects; a response with that token
cancels it and any status but SUCCESS disconnects.

**Advertised.** The station `IftypeExtendedCapability` and the
multiple-link request's Basic MLE carry MLD Capabilities and Operations
0x0020 (TTLM negotiation SAME, from IWL_MLD_CAPA_OPS);
LINK_RECONF_SUPPORT (0x2000) stays clear (§3.161). narf-wireless adds
NL80211_CMD_SET_TID_TO_LINK_MAPPING and `set_ttlm` (spec §3).

**Not covered.** Linux never sends a station teardown
(`ieee80211_send_teardown_neg_ttlm` has no caller). The single-link MLD
request still carries no MLD capabilities (mac80211 copies them into every
MLD request). `dialog_token_alloc` restarts per association (Linux keeps it
per interface). The sc_ttlm_neg staged-switch engine (switch times in
negotiated TTLM, map clipping on reconfiguration) was removed: Linux has
neither. Tests (unexecuted): `smoke_iwl_mld_neg_ttlm_parse_and_suggested_map`,
`smoke_iwl_mld_neg_ttlm_ap_request_apply_and_teardown`,
`smoke_iwl_mld_neg_ttlm_station_request_response_and_timeout`,
`smoke_iwl_mld_ml_reconfiguration_response` (moved to sc_ml_reconf.rs),
`smoke_iwl_device_mld_capa_advertises_ttlm_negotiation_only`
(`drivers/wireless/iwlwifi/mlo`), `smoke_nl80211_set_ttlm_contract`
(`wireless/mlo`).

### 3.170 iwlwifi.ko station extensions: CQM, CSA, MIC failure, statistics, TX power (B29, part)

**Linux.** mac80211 raises these for every iwlwifi vif: `ieee80211_cqm_rssi_notify`
(mvm/rx.c `iwl_mvm_update_link_sig`, mld/stats.c `iwl_mld_update_link_sig`),
`ieee80211_cqm_beacon_loss_notify` (mld/link.c
`iwl_mld_handle_missed_beacon_notif`), `cfg80211_ch_switch_started_notify` /
`cfg80211_ch_switch_notify`, `cfg80211_michael_mic_failure` (wpa.c
`ieee80211_rx_h_michael_mic_verify`), `sta_set_sinfo` with
`iwl_mvm_mac_sta_statistics` / `iwl_mld_mac80211_sta_statistics`,
`iwl_mvm_mac_get_survey`, and `ieee80211_set_tx_power` /
`ieee80211_get_tx_power`.

**Module.** The built-in devices raise and apply these from their service
step (§3.85, §3.86, §3.89, §3.91, §3.93, §3.95). The loadable module now does
the same over the `WIFI` host's version-2 station extensions
(drivers/wireless/specification/spec.md §4.1, the shared records in
`narf_wireless::module_wire`). Both radios (`module/netdev.rs` Gen3,
`module/mvm_netdev.rs` Gen2, glue in `module/station_ext.rs`) register
`FLAG_EXTENDED` with `CQM_RSSI | STATION_STATS | TX_POWER`:

- `SET_CQM_RSSI` becomes the beacon-filter threshold
  (`set_station_power` / `station_set_power`, as built in), and the
  crossings and the Gen3 missed-beacon notification are reported as `CQM`.
- The CSA owners' events go out as `CHANNEL_SWITCH`. Gen3 module TX now
  also waits while the switch blocks the queues
  (`ieee80211_vif_block_queues_csa`); Gen2 already did.
- Michael MIC failures are reported, so the module lists WEP-40/104 and
  TKIP and takes their keys and joins exactly as built in (Gen3: always;
  Gen2: with the `wpa2` key path).
- The station record (station_stats.rs `Snapshot`) is published at most
  every 250 ms while authorized, with the association's age in
  milliseconds; the host advances the connected and inactive times to the
  query. The survey is published with it (Gen3 on API89 only, as built in).
- `SET_TX_POWER` carries the user level. It is applied as built in
  (Gen3 `set_user_tx_power` + `request_power_update`; Gen2
  `station_set_tx_power_limit`), and the link power is reported as
  `TX_POWER` when it changes.

**Not covered.** The counters behind GET_STATION can be up to 250 ms
stale, and the inactive time is advanced from the last report (built in,
it is read at query time). The other B29 gaps (AP/P2P/IBSS/TDLS, monitor,
scheduled scan, roaming, WoWLAN/D3, system PM, BIOS tables, thermal
zone/rfkill/LED, MEI, MLO further links) are unchanged. Tests
(unexecuted): `wireless/module-wire` `smoke_module_wire_station_record_round_trip`,
`smoke_module_wire_station_record_rejects_malformed`,
`smoke_module_wire_survey_round_trip`, `smoke_module_wire_event_records`;
`wireless/module-host` `smoke_module_host_station_extensions_follow_ext_flags`
and the extended `smoke_module_host_register_wiphy_decode_rejects_malformed`.

### 3.171 iwlwifi.ko system sleep without WoWLAN (B29, part)

**Linux.** With no WoWLAN configuration, cfg80211 `wiphy_suspend` leaves
every interface (`cfg80211_leave_all`: the station's disconnect is
reported as locally generated), mac80211 `__ieee80211_suspend` stops the
device (`iwl_mld_mac80211_stop` / `iwl_mvm_mac_stop`), and resume runs
`ieee80211_reconfig` (`iwl_mld_mac80211_start` / `iwl_mvm_up`).
`iwl_pci_driver` has no `.shutdown`.

**Module.** `module/system_pm.rs` registers one polled device-PM callback
per probed device (`narf_register_device_pm`, modules/src/module_pm.rs)
after the poller. SUSPEND/RESUME start the bound radio's work on the module
executor and return `IN_PROGRESS` until it finishes. The work is the
built-in non-WoWLAN path (§3.80 / §3.125 describe the WoWLAN one):

- Gen3 (`module/netdev.rs`): abort a running scan, disconnect
  (`Device::close_locked`), report `DISCONNECTED` (reason 3, locally
  generated) when associated, then the bounded transport stop. Resume is
  the recovery restart (`Device::recover`: the MAC, chains, channels and
  PHY must come back unchanged).
- Gen2 (`module/mvm_netdev.rs`): `Operation::Close`, the same report, then
  `Operation::Suspend` (`suspend_transport`); the stopped owner is restarted
  by `Operation::Recover` on resume.

While suspended, `SCAN_REQUEST` and `CONNECT` are refused with `-EBUSY`. A
failed suspend leaves the radio usable, because the kernel does not resume
it. After a failed resume the radio retries the restart before the next
scan or connect. Built in, a failed resume leaves the device suspended.
SHUTDOWN returns 0, as Linux has no shutdown hook. The registration is
optional: if it is refused, probe continues and logs it.

**Not covered.** Net-detect in the module (§3.172 has WoWLAN). Runtime PM
is not covered either; the built-in driver has none. Tests: none new (the
module callback is reached only through the module loader; the
`modules/e2e` iwlwifi fixture does not suspend).

### 3.172 iwlwifi.ko WoWLAN (B29, part)

**Linux.** `iwl_mvm_suspend` / `iwl_mld_suspend` with a WoWLAN
configuration take an associated station into D3, and
`iwl_mvm_resume` / `iwl_mld_resume` bring it back
(`ieee80211_report_wowlan_wakeup`, `ieee80211_gtk_rekey_notify`, or
`ieee80211_resume_disconnect` and a restart). `.set_wakeup` calls
`device_set_wakeup_enable` and `.set_rekey_data` keeps the supplicant's
KEK/KCK (§3.80, §3.120, §3.125).

**Module.** `module/wowlan.rs` holds the built-in WoWLAN host state for
both radios over the `WIFI` host's `ext::WOWLAN` records
(drivers/wireless/specification/spec.md §4.1). The admitted surface
(Gen2 `Owner::wowlan_capable`, Gen3 `wowlan_admit` as
`Device::wowlan_admit`) is reported as `WOWLAN_SUPPORT` after
`REGISTER_WIPHY`, with the net-detect fields zeroed.

- `SET_WOWLAN` is checked again with `Wake::from_config`, as built in. A
  change of enablement runs `.set_wakeup` through `narf_pci_pm_op`'s
  `device_set_wakeup_enable`. That op now works on any bound function,
  without a `narf_pci_pm_register` (modules/src/kabi_net.rs,
  MODULE_AUTHORING.md).
- `SET_REKEY_DATA` keeps `RekeyMaterial::from_nl80211` for the current BSS.
- Suspend (`module/system_pm.rs`, §3.171): an associated station with a
  configuration enters D3 first. Gen2 runs `Owner::wowlan_suspend`: the port
  closes and carrier stays. Gen3 runs `Connection::wowlan_suspend` and keeps
  the hand-off. A failed D3 entry aborts the suspend and loses the station,
  as built in. Without a configuration or an association, the ordinary
  §3.171 path runs.
- Resume: `wowlan_resume` records the wake report. On a kept connection
  a firmware rekey is reported as `GTK_REKEY` (both radios), and Gen2 also
  reopens the port (`admit_port`). Otherwise the station is lost: `DISCONNECTED` is reported
  and the restart of §3.171 runs.

While suspended, neither service step touches the transport.

**Not covered.** Net-detect is §3.178. The ARP/NS protocol offload is sent with no addresses,
because a module cannot read the interface's IPv4/IPv6 addresses (built in:
`HostAddresses::of_interface`). The wake report is kept but not delivered
(neither is it built in). Tests (unexecuted): `wireless/module-wire`
`smoke_module_wire_wowlan_records`; `wireless/module-host`
`smoke_module_host_wowlan_follows_ext_flags`.

### 3.180 Gen2 userspace MLME: AUTHENTICATE/ASSOCIATE/DEAUTHENTICATE/DISASSOCIATE (B7b)

**Linux source.** mac80211 `mlme.c::{ieee80211_mgd_auth,ieee80211_prep_connection,ieee80211_auth,ieee80211_rx_mgmt_auth,ieee80211_mgd_assoc,ieee80211_do_assoc,ieee80211_mgd_deauth,ieee80211_mgd_disassoc,ieee80211_report_disconnect}`
over mvm (`iwl_mvm_mac_sta_state` NOTEXIST→NONE at prep,
`iwl_mvm_mac_mgd_prepare_tx`). Code: `mvm_mlme.rs` (owner exchanges),
`mvm_mlme_device.rs` (state and the nl80211 calls), `mvm_station.rs`
(`station_join` split into `station_prepare` and the rest), `mvm_assoc.rs`
(a refused or unanswered association returns the disabled peer to
`LinkActive`; Reassociation Response admitted; the leave subtype).

**Advertised.** AX200/AX201 return true from `supports_userspace_mlme`
where the external-supplicant key path exists (`supports_external_supplicant`).
As for Gen3 (§3.83), nl80211 then advertises AUTHENTICATE/ASSOCIATE/
DEAUTHENTICATE/DISASSOCIATE and `NL80211_FEATURE_SAE` and drops the
PSK/SAE offload flags, so wpa_supplicant runs its own SME (SAE included);
CONNECT keeps the in-driver PSK and SAE owners (`supports_sae_offload` is
unchanged and CONNECT with SAE still uses the native SAE owner).

**Authentication.** Open System, FT and SAE (`AuthFrame`, shared with
Gen3). The first AUTHENTICATE for a BSS runs on the retained worker
(`Operation::MlmeAuth`): the PHY offer is selected without a security
check (`select_mlme_offer`), then `station_prepare` builds PHY context,
AP station, management queue, link power and the active link, and the
owner stays at `LinkActive`. Each AUTHENTICATE enables the peer (STA
MODIFY v12 `disable_tx` off), sends the frame up to
`IEEE80211_AUTH_MAX_TRIES` times on the management queue with the
management rate and its own sequence counter, waits 2 s per try for an
Authentication frame of the same algorithm, classifies it as
`ieee80211_rx_mgmt_auth` does and disables the peer again. Denied or
timed out releases the owner (`station_close` from `LinkActive`);
Authenticated keeps it 5 s (`IEEE80211_AUTH_WAIT_ASSOC`), an SAE step 2 s,
and never past 10 s from the prep. The pump releases an expired state. A
current association is left first, locally, reported as a local
deauthentication.

**Association.** Only on the authenticated state of the same BSS and
channel. A supplicant RSNE/WPA element or Privacy makes the
external-supplicant association (`Credential::External`, §3.82); without
them only an unprotected BSS associates. The shared plan is built with
the supplicant's security and elements and returns its request without
running an authentication of its own (`JoinPlan::authenticated_externally`);
`prev_bssid` sends it as a Reassociation Request. WMM, sequence and SMPS
handling are those of the CONNECT request. Up to
`IEEE80211_ASSOC_MAX_TRIES` requests; a refusal returns the response frame
and releases the owner; success runs the CONNECT tail (AID/LINK/MAC, data
owner, `secure_external_using`, port, power save) and opens the port with
the response frame returned. A TKIP/WEP ASSOCIATE after an HT/VHT/HE prep
is refused (mac80211 would re-prep in legacy mode). Request errors found
before any frame leave the authentication state unchanged.

**Leaving.** DEAUTHENTICATE of the authenticating BSS sends a best-effort
Deauthentication and releases the owner. For the current AP the close
sends the requested subtype and reason (none for a local state change)
instead of the CONNECT Deauthentication (reason 3), and reports
DEAUTHENTICATE/DISASSOCIATE plus DISCONNECT. Carrier loss of a
userspace-SME association is reported as a local deauthentication.

**Not covered.** The module (`mvm_netdev`, no MLME events in the WIFI v2
host) keeps CONNECT only; FT over the DS and SA Query (no station
REGISTER_FRAME/FRAME); association comeback is a refusal; an AP
Deauthentication received while authenticating is not forwarded; frames
received between AUTHENTICATE calls are not kept (an AP SAE confirm sent
before the station's is lost). Tests (unexecuted):
`smoke_gen2_mlme_authentication_exchange`,
`smoke_gen2_mlme_association_accept_and_refusal`,
`smoke_gen2_mlme_worker_admission`.


### 3.150 FTM responder (B17; AX200/AX201 and AX210 AP owners, implementation, validation pending)

Linux: mvm/ftm-responder.c (`iwl_mvm_ftm_responder_cmd`,
`iwl_mvm_ftm_responder_set_bw_v1/_v2`, `iwl_mvm_ftm_responder_set_ndp`,
`iwl_mvm_ftm_responder_dyn_cfg_v2/_v3`, `iwl_mvm_ftm_start_responder`,
`iwl_mvm_ftm_restart_responder`), mvm/mac80211.c and mld-mac80211.c (the
responder at AP start, BSS_CHANGED_FTM_RESPONDER), mac80211 cfg.c
(`ieee80211_set_ftm_responder_params`). Linux mld has no responder.

The Gen2 netdev and the Gen3 netdev on the mvm-driven AX210 advertise
`NL80211_EXT_FEATURE_ENABLE_FTM_RESPONDER` when AP-capable with
`IWL_UCODE_TLV_CAPA_FTM_CALIBRATED` and a TOF_RESPONDER_CONFIG_CMD
version 6..10 (absent = 6). The AP plan now admits an enabled
NL80211_ATTR_FTM_RESPONDER. After a started AP enables its beacon, and on
SET_BEACON with the attribute (the native async AP path now carries it),
TOF_RESPONDER_CONFIG_CMD (LOCATION_GROUP 0x8/0x4) is sent: CHAN_INFO,
BSSID (our address) and STA_ID (the AP broadcast station 1) valid, the
TOF bandwidth enum (v6) or format/bandwidth byte (v7+, 160 MHz from v9),
ctrl position, NDP parameters (v8+), BSS colour 1 and the 7/1000 NTB
spacing (v9+), the PHY band (v10); 28 octets up to v8, 32 from v9. With
LCI or civic location TOF_RESPONDER_DYN_CONFIG_CMD (0x5) follows: v2
lengths and the 4-aligned Measurement Report elements (400-octet bound),
v3 the fixed 160-octet buffers with LCI|CIVIC valid (-ENOBUFS beyond);
other versions are -EOPNOTSUPP. Failures are logged and the AP keeps
running, as Linux warns. A P2P GO gets no responder ("not in AP mode").

Not covered: re-sending the PHY context before the command
(`iwl_mvm_phy_ctxt_changed` with an unchanged chandef; the native AP owner
keeps its own), PASN responder stations (vendor/debugfs only), disabling
the responder (an empty FTM_RESPONDER nest stays -EOPNOTSUPP in NARF;
mvm sends no disable), the TOF_RESPONDER_STATS notification and
NL80211_CMD_GET_FTM_RESPONDER_STATS, responder restart after a firmware
recovery (the native AP owners stop on recovery), Bz/Sc and `iwlwifi.ko`.
Tests (unexecuted): `drivers/wireless/iwlwifi/ftm`
`smoke_iwl_ftm_responder_config_layouts`,
`smoke_iwl_ftm_responder_dynamic_config`.

### 3.161 AP-initiated ML link removal (B27, Sc/Bz MLD; implementation, validation pending)

**Linux source.** mac80211 `mlme.c` `ieee80211_ml_reconfiguration` (from
`ieee80211_rx_mgmt_beacon`), `ieee80211_ml_reconf_work`; `parse.c` (one
element per Multi-Link type); `ieee80211-eht.h` `ieee80211_mle_size_ok`,
`ieee80211_mle_reconf_sta_prof_size_ok`; cfg80211
`cfg80211_links_removed`. Code: `sc_ml_reconf.rs` (`ap_removal`,
`ApRemoval`), `connection_ml_reconf.rs`, narf-wireless
`nl80211::notify_links_removed`.

**Behaviour.** Every beacon of an MLD association is searched for the
Reconfiguration Multi-Link element (type 2, defragmented). Each per-STA
profile names a removed link (mac80211 ignores the operation type) with
its AP Removal Timer; an undersized profile or no element changes
nothing, and an element naming no valid link cancels a planned removal.
The removal is due after the first non-zero `beacon_int * (timer - 1)`
TU (else the smallest), as mac80211 computes it. When due: no usable link
left disconnects; a removed active link is left first through the
active-link request (kept dormant meanwhile; mac80211 sets the active
links inside the same work); then the link leaves the valid links, its
group keys are no longer required by the session, the dormant bit is
cleared, NL80211_CMD_LINKS_REMOVED (154, MLO_LINKS nesting MLO_LINK_ID per
link) is sent and the reported MLO connection drops the link. No firmware
command is involved beyond the ordinary link deactivation. narf-wireless
`BasicMultiLink::from_ies` now skips Multi-Link elements of other types
(and their fragments), so a Reconfiguration MLE beside the Basic MLE no
longer fails the beacon's Basic MLE parse.

**Not covered.** Removal of the native association link disconnects
(it holds FWlink0/STA0; mac80211 continues on another link). Station
ML reconfiguration (NL80211_CMD_ASSOC_MLO_RECONF,
`ieee80211_mgd_assoc_ml_reconf`) is not offered: adding links needs the
response's per-STA profile admission and the Group Key Data that mac80211
hands to the supplicant (in-driver here), so the command is not listed and
LINK_RECONF_SUPPORT stays unadvertised. The request builder and response
parser in `sc_ml_reconf.rs` follow Linux and are fixture-tested only.
Tests (unexecuted): `smoke_iwl_mld_ap_link_removal_timer_and_cancel`
(`drivers/wireless/iwlwifi/mlo`), `smoke_mld_basic_mle_beside_reconfiguration_mle`
(narf-wireless association).

### 3.151 Gen2 (API77) IBSS / ad-hoc (B2; implementation, validation pending)

Linux: mvm/mld-mac80211.c (`iwl_mvm_mld_start_ibss` ->
`iwl_mvm_mld_start_ap_ibss`, `iwl_mvm_start_ap_ibss_common`), mvm/mld-mac.c
(`iwl_mvm_mld_mac_ctxt_cmd_ibss`), mvm/link.c (`ibss_bssid_addr`),
mvm/mld-sta.c (`iwl_mvm_mld_add_mcast_sta`, `iwl_mvm_mld_add_bcast_sta` with
`baddr = link_conf->bssid` for ADHOC), mvm/sta.c (`iwl_mvm_sta_send_to_fw`,
`iwl_mvm_add_int_sta_common`), mvm/tx.c (`iwl_mvm_get_ctrl_vif_queue`),
mvm/mac-ctxt.c (`iwl_mvm_rx_beacon_notif` `ibss_manager`); mac80211 ibss.c.

The AX200/AX201 netdev advertises ADHOC when the retained API77 AP consumers
are present (`Owner::ap_capable`; mvm sets ADHOC unconditionally). It is a
role switched while down, as for AP and monitor (`mvm_ibss_device.rs`).
JOIN_IBSS runs as retained control work: the owner's scan cache selects a
matching IBSS, else one is created (random or fixed BSSID). The owner
(`mvm_ibss.rs` `ibss_prepare`) builds a new emission class,
`Emission::Ibss` (NIPW tag 12), in both §3.11 modes: Linux power (default)
is SET_LINK with the host ceiling capped at the 22 dBm NVM default; with
`signed-tx-qualification` the netdev loads
`iwlwifi/mvm-api77-legacy20-ibss-power-v12-<mac>.bin` and its SAR goes
first. The program needs host initiation without DFS and the firmware MCC
VALID/ACTIVE without RADAR (LAR MCC_UPDATE reply, or the non-LAR NVM map
with NVM_CHANNEL_IBSS); `MvmPower::Ibss`, `Transaction::with_mvm_ibss` and
`Program::new_mvm_ibss` refuse AP/GO/monitor fences and vice versa. The
shared `ibss_session` owner (§3.115) then runs over the API77 adapter
(`Session::start_native` with the plan): MAC_CONFIG IBSS, LINK_CONFIG with
the BSSID, legacy PHY (+RLC), role power before link activation, the beacon
template (v13), and ADD_STA v12 stations through `Adapter::ibss_peer`: the
multicast station, the broadcast station at the BSSID and peers with
`IWL_STA_LINK`, AID 0 and, for a WMM peer only, `STA_MODIFY_UAPSD_ACS` with SP
128. RX uses the API77 v1 descriptor TSF and mvm `fw_rates_ver` for merge
decisions; BEACON_NOTIFICATION v6 with `IWL_UCODE_TLV_API_SHORT_BEACON_NOTIF`,
else v5. Data runs under `mvm_publication::Power::Ibss` (device source,
receive generation, bound emission program). A merge is a transport stop, a
firmware restart (`Operation::Recover`) and a rejoin of the heard IBSS
driven by the pump. Leave, DOWN, close, source/policy loss, firmware failure
and system suspend use the bounded transport stop; the next join restarts
the firmware.

Not covered: as §3.115 (IBSS_RSN, WEP, HT/VHT IBSS, IBSS CSA/DFS, more than 8
peers), scanning while in ADHOC mode, rejoin after resume, and `iwlwifi.ko`.
Tests (unexecuted): `drivers/wireless/iwlwifi/ibss`
`smoke_iwl_mvm_ibss_station_layouts`, `smoke_iwl_mvm_ibss_power_role`.

### 3.152 Gen2 (API77) TDLS (B3; AX200/AX201 station, implementation, validation pending)

Linux: mvm/mac80211.c (`iwl_mvm_mac_sta_state_common` for `sta->tdls`:
`IWL_TDLS_STA_COUNT`, P2P refusal, `iwl_mvm_recalc_tdls_state`), mvm/sta.c
(`iwl_mvm_add_sta` with `IWL_STA_TDLS_LINK`, `iwl_mvm_sta_send_to_fw`,
`iwl_mvm_send_sta_key`, `iwl_mvm_rm_sta`), mvm/tdls.c (`iwl_mvm_tdls_config`,
`iwl_mvm_mac_mgd_protect_tdls_discover`), mvm/power.c
(`iwl_mvm_power_set_pm`: no PM with a TDLS station); mac80211 as §3.118.

The AX200/AX201 netdev advertises TDLS (§3.118's nl80211 surface) with
`IWL_UCODE_TLV_CAPA_TDLS_SUPPORT` and the exact ADD_STA v12, REMOVE_STA v2,
SCD_QUEUE_CONFIG v3, TXPATH_FLUSH v2, TLC v3/v4 and ADD_STA_KEY v2/v3
commands, under Linux power (§3.11). The shared `tdls::Control` answers
requests; the Maintain work applies the actions in the data owner
(`mvm_tdls.rs`), each command under the station's applied link power: a
peer is ADD_STA `IWL_STA_TDLS_LINK` (ids 1..4, legacy SISO 20 MHz mask, WMM:
`STA_MODIFY_UAPSD_ACS` with SP 128) with four TVQM AC queues; authorization
re-sends ADD_STA with the AID and a TLC of the peer's legacy rates; the TPK
is ADD_STA_KEY for the peer's station id (CCMP, or GCMP with the new RX API)
at key offset 8 + n; removal flushes, removes the key, queues and REMOVE_STA.
With `IWL_UCODE_TLV_CAPA_TDLS_CHANNEL_SWITCH`, TDLS_CONFIG_CMD (VER_1, 100
octets: `IWL_MVM_TDLS_FW_TID` 4, SSN 0, `is_initiator`) follows each peer
add/remove. A discovery request first sends SESSION_PROTECTION_CMD (with
`IWL_UCODE_TLV_CAPA_SESSION_PROT_CMD`; its notifications are consumed), else
a time event (§3.155). Discovery protection also works before the first
TDLS peer is installed.
Data to an enabled peer goes direct on its AC queue (DA SA BSSID, QoS on a
WMM association, protected once keyed), never in an AP-path BA/A-MSDU
batch; no-DS data from an authorized peer is delivered with the per-TID,
per-RX-queue PN check. A peer present turns PM and automatic SMPS off.
Disassociation removes every peer before the AP station.

Not covered: as §3.118 (HT/VHT links, BA, channel switch, buffer STA, peer
PSM/U-APSD, teardown via the AP), the AC of AP-path TDLS frames (they take the
data path's TID), the signed qualification (no TDLS emission program, so
TDLS stays unadvertised with `signed-tx-qualification`), and `iwlwifi.ko`.
Tests (unexecuted): `drivers/wireless/iwlwifi/tdls`
`smoke_iwl_mvm_tdls_station_layout`, `smoke_iwl_mvm_tdls_key_and_config_layout`,
`smoke_iwl_mvm_tdls_rate_bitmap`.

### 3.162 EMLSR exit and retry on BT activity (B27/B20, Sc/Bz MLD; implementation, validation pending)

**Linux source.** mld `coex.c` `iwl_mld_handle_bt_coex_notif` (a change
of `bt_is_active` calls) `mlo.c` `iwl_mld_emlsr_check_bt` and
`iwl_mld_retry_emlsr`. Code: `sc_emlsr::bt_check`,
`connection_mlo_coex.rs`; the input is `Hardware::bt_active()` (§3.106),
fed through `Connection::set_bt_coex` each worker step.

**Behaviour.** Only on a change of BT activity and only for an
EMLSR-capable MLD association: BT turning on while in EMLSR with an
active 2.4 GHz link exits EMLSR with EXIT_BT_COEX keeping the primary link
(the prevention timer of `iwl_mld_check_emlsr_prevention` applies); BT
turning off outside EMLSR with no blocking reason requests the internal
MLO scan (IWL_MLD_AUTO_EML_ENABLE), whose selection may enter EMLSR again.
Link grading already refuses a 2.4 GHz EMLSR link while BT is active
(`iwl_mld_emlsr_disallowed_with_link`). No firmware command beyond the
ordinary link deactivation is involved.

**Other EMLSR triggers.** Per-link RSSI and traffic low latency are
§3.167, channel-load exits and rescans are §3.168, and MLO CSA is §3.164.
Linux's declared RFI exit reason has no trigger in the referenced mld
implementation (§3.167). Test (unexecuted):
`smoke_iwl_mld_emlsr_bt_exit_and_retry` (`drivers/wireless/iwlwifi/mlo`).

### 3.173 iwlwifi.ko roaming (B29, part; Gen3)

**Linux.** cfg80211 `cfg80211_connect` on a connected station with another
BSS of the ESS makes mac80211 reassociate: the Reassociation Request names
the current AP (`ieee80211_mgd_assoc` with `prev_bssid`), and the driver
moves its station, keys and queues.

**Module.** The Gen3 radio (`module/netdev.rs`) registers `ext::ROAM`, and
`ROAM` events run `Device::roam`'s steps. A refusal before anything
changes keeps the link: an External credential (as built in), a target that
is not in the last scan, or no authorized association. Otherwise the radio
drops the carrier, leaves the current AP (`Connection::disconnect`),
installs a policy transaction, and runs
`Connection::associate_links_in_domain` with `roam_from` (the current AP),
followed by the station policy fence and carrier. The outcome is
`CONNECT_RESULT`. If a failure comes after the old AP was left, the radio
stops the transport and reports `DISCONNECTED`, as built in, where the roam
failure loses the station. The user TX power and power save are applied to
the new link as on a connect.

**Not covered.** Gen2: the built-in AX200/AX201 owner does not roam
either, so `supports_roam` stays false. MLO roaming (B27). Tests
(unexecuted): `wireless/module-host`
`smoke_module_host_roam_follows_ext_flags`.

### 3.174 iwlwifi.ko hardware RF-kill report (B29, part)

**Linux.** `wiphy_rfkill_set_hw_state` from mvm `iwl_mvm_set_hw_rfkill_state`
/ `iwl_mvm_set_hw_ctkill_state` and mld `iwl_mld_set_hw_rfkill_state`: the
rfkill core learns the hard block, and cfg80211 shuts a newly blocked
radio's interfaces down (`cfg80211_rfkill_block_work`).

**Module.** Both service steps call `radio_kill_changed` on every pass,
also while the radio is down. This is the built-in `platform_step`'s
first half (§3.102, §3.103): the RF-kill switch sampled while stopped, and
CT-kill. Each change is reported as `RFKILL` (`module_wire` opcode 0x0f,
`blocked u8`, no capability bit). The host calls `rfkill::set_hw_blocked`
for the shell's wiphy. Gen2 gets a small `Owner::radio_kill_changed`
accessor (module build). The Gen2 module service now sends every extension
report whatever the carrier; the host refuses association reports when
there is no association.

**Not covered.** CSME's "not owner" hard block (no iwlmei in the module,
§3.132). The radio LED: the LED class KABI needs the `PlatformDriver` cap,
which the iwlwifi.ko manifest does not request. The thermal zone and
cooling device: no KABI. Tests (unexecuted): `wireless/module-wire`
`smoke_module_wire_rfkill_record`; `wireless/module-host`
`smoke_module_host_rfkill_report_sets_hw_state`.

### 3.181 Gen3 WoWLAN net-detect: AX210 API89 (mvm) and Bz/Sc (mld) (B26)

**Linux source.** `mvm/d3.c::{iwl_mvm_netdetect_config,__iwl_mvm_suspend,iwl_mvm_d3_notif_wait,iwl_mvm_nd_match_info_handler,iwl_mvm_query_netdetect_reasons,__iwl_mvm_resume}`,
`mvm/scan.c::iwl_umac_scan_get_max_profiles`,
`mld/d3.c::{iwl_mld_wowlan_suspend,iwl_mld_netdetect_config,iwl_mld_wait_d3_notif,iwl_mld_netdetect_match_info_handler,iwl_mld_process_netdetect_res,iwl_mld_wowlan_resume}`,
`mld/mac80211.c` (`WIPHY_WOWLAN_NET_DETECT`, `max_nd_match_sets =
IWL_SCAN_MAX_PROFILES_V2`, `NL80211_FEATURE_ND_RANDOM_MAC_ADDR`). Code:
`mld_net_detect.rs` (suspend/resume), `sc_scheduled.rs`
(`scheduled_firmware_start`, `scheduled_channels`, `scheduled_address`,
`abort_scheduled_scan`, shared with the scheduled scan), `mld_d3.rs`,
`mld_wowlan_device.rs`; reuses `mvm_d3.rs` (`parse_match_info`,
`report_net_detect`).

**Advertisement.** The §3.125 D3 surface gains net-detect with 8 match sets
when SCAN_OFFLOAD_UPDATE_PROFILES is version 3 (mvm
`iwl_umac_scan_get_max_profiles`; mld always 8; the only profile layout the
Gen3 scheduled scan sends), plus the ND random-address feature.
`wowlan_net_detect_limits` is the scheduled-scan limits with that match
count; SET_WOWLAN re-validates against them.

**Suspend.** An unassociated station with `nd_config` ("if we're not
associated, this must be netdetect"): a running scheduled scan is stopped
(`iwl_*_scan_stop(SCHED)`), then the scheduled-scan firmware start runs
with the request (channels from its frequencies, else every NVM channel,
non-PSC 6 GHz removed; the random address; directed probes under the
scheduled-scan power rules), then D3_CONFIG_CMD (mvm: 10 s minimum sleep;
mld: zeroed) and the D3 transport (§3.124). No WOWLAN_CONFIGURATION,
patterns or offloads are sent. Without `nd_config`, or with any station,
MLME, P2P or reset state, the ordinary suspend runs.

**Resume.** D3 exit, then WOWLAN_INFO, the wake packet when its reason is
set, D3_END, and OFFLOAD_MATCH_INFO_NOTIF (SCAN_GROUP 0xfc): mld expects it
(`IWL_D3_ND_MATCH_INFO`; without it the resume fails and restarts), mvm
takes it when it came (notification-based results). The report is
`iwl_mvm_query_netdetect_reasons` / `iwl_mld_process_netdetect_res` (§3.122
rules: a firmware reason reports only itself, no match is a non-wireless
wake, profile `i` is match set `n - i - 1` with the frequencies its channel
bits select from the request's channel list). Unless D3_END requires a
reset, mvm stops the scan (SCAN_ABORT_UMAC of the scheduled slot); in mld
the match info ended it (`scan.status = 0`). Success keeps the idle
station running without a restart; anything else restarts.

**Not covered.** Query-based results (only without WOWLAN_INFO
notifications), the D3 power/regulatory updates of the resume (as
§3.125), 11-profile firmwares, iwlwifi.ko (B29). Tests (unexecuted):
`smoke_gen3_wowlan_net_detect_scans_in_d3_and_reports_the_match`
(`drivers/wireless/iwlwifi/gen3/wowlan`).

### 3.182 User TX power on the AP/GO link (B16)

**Linux source.** mac80211 `iface.c::__ieee80211_recalc_txpower` (an AP's
`bss_conf.txpower` = min(channel power, `user_power_level`)) and
BSS_CHANGED_TXPOWER into mvm/mac80211.c `iwl_mvm_set_tx_power`
(`iwl_mvm_link_changed`) and mld/power.c `iwl_mld_set_tx_power`. Code:
`ap_session.rs` (`user_link_power`, `service_power`), `mvm_ap_power.rs`,
`mvm_txpower.rs` (`ap_user_power`, `ap_user_link`), `ap_device.rs`
(`start_ap_power`), `mvm_ap_device.rs`, `device.rs`.

**Behaviour.** The §3.85 user level now bounds AP and P2P GO links too. At
the role's start the link's REDUCE_TX_POWER carries min(regulatory program
power, user level) on Gen3, and on Gen2 the role's SET_LINK is the
host-qualified planned power bounded by the user level (the SAR chain
table and the acknowledged power used by the emission fence are
unchanged). A later SET_WIPHY TX power change marks the AP session
(BSS_CHANGED_TXPOWER) and the pump runs one control job that re-sends the
link power from the current level; a failed re-send stops the AP.

**Not covered.** Per-vif power (NL80211_FEATURE_VIF_TXPOWER is not
advertised); iwlwifi.ko; the remaining B16 items of §3.88. Tests
(unexecuted): `smoke_iwl_user_tx_power_bounds_ap_link`
(`drivers/wireless/iwlwifi/power`).

### 3.183 Starting while CSME owns the device (B24)

**Linux source.** `pcie/gen1_2/trans.c::iwl_pcie_prepare_card_hw`
(`trans->csme_own`), `mvm/ops.c::{iwl_op_mode_mvm_start,iwl_mvm_start_get_nvm,iwl_mvm_start_post_nvm,iwl_mvm_mei_sap_connected,iwl_mvm_sap_connected_wk}`,
`mvm/mac80211.c::iwl_mvm_mac_start` (`iwl_mvm_mei_get_ownership`), iwlmei
`iwl_mei_get_ownership` (`MEI_OWNERSHIP_RETAKE_TIMEOUT_MS`). Code:
`bootstrap.rs` (`start`, `start_mvm`, `schedule`), `mei.rs`
(`NOT_OWNER`, `wait_for_owner`, the `sap_connected`/`rfkill` callbacks).

**Behaviour.** The mvm families (AX200/AX201, AX210/AX211) ask CSME for
the device before the retained startup leaves `Parked`
(`iwl_mvm_mei_get_ownership`, 500 ms). A refusal or timeout no longer
fails the device for good: it stays parked, registers nothing, and the
startup waits for SAP to connect (`sap_connected` → `sap_connected_wk`) or
CSME to hand the device over (iwlmei's ownership reply clears the "not
owner" RF-kill; iwlmei repeats the request after 60 s), at most 60 s
between tries, without consuming the firmware-staging attempts. Once CSME
grants ownership the ordinary start runs (the later ownership request in
`Hardware::start` returns at once). Without SAP, or with AMT off, nothing
changes. Bz/Sc (mld) have no iwlmei.

**Not covered.** Linux registers the wiphy at once from CSME's NVM
(`iwl_mei_get_nvm`, `iwl_parse_mei_nvm_data`) with the hard RF-kill
"not owner" set and loads firmware at interface up; NARF boots firmware at
probe, so its interface appears only when CSME hands the device over (the
Linux path for a NULL CSME NVM). A device already started that CSME takes
later keeps §3.132's RF-kill behaviour. Tests (unexecuted):
`smoke_iwl_mei_deferred_start_retries_on_sap_events`
(`drivers/wireless/iwlwifi/mei`).

### 3.184 AX210 POWER_TABLE 32K clock from BIOS ECKV (B23, part)

**Linux source.** `mvm/fw.c::iwl_mvm_get_bios_tables` (`mvm->ext_clock_valid
= !iwl_bios_get_eckv(..) && eckv`), `mvm/power.c::iwl_mvm_power_update_device`
(`DEVICE_POWER_FLAGS_32K_CLK_VALID_MSK`), `fw/regulatory.c::iwl_bios_get_eckv`.
Code: `bios.rs` (`eckv_valid`), `mld_platform.rs` (`ext_clock_valid_for`),
`runtime_mld_power.rs` (`mvm89_ext_clock_valid`), `mld_start.rs`, `ps.rs`
(`Firmware::ext_clock_valid`).

**Behaviour.** AX210/AX211 (mvm API89) read ECKV once at boot, before the
first POWER_TABLE_CMD (Gen3 otherwise reads the BIOS tables lazily at the
first association), and set bit 12 in that command and in every device
power command the station power owner sends later. mld (Bz/Sc) never sets
it, as Linux; Gen2 already did (§3.101). The module uses the same acquisition
and publication owner through the bound-device BIOS KABI (§3.179).

**Remaining B23 ownership.** Gen3 context-info ECKV/DSBR/STEP and WPFC
are §3.187, which also records the puncturing/SAR-selection applicability.
WRDD as an initial regulatory hint and UEFI OEM PNVM/reduced-power images
remain open. Tests (unexecuted):
`smoke_iwl_bios_scalar_tables_follow_linux` (extended).


### 3.175 iwlwifi.ko monitor mode (B29, part; Gen2 and Gen3)

**Linux.** As §3.110 / §3.111: `WANT_MONITOR_VIF`, a monitor never paired
with another vif, the LISTENER MAC with its fixed promiscuous filter, the
monitor/sniffer station and its TID-8 queue, and mac80211's radiotap RX.

**Module.** `module/monitor.rs` carries the netdev side for both radios over
the `WIFI` host's `SET_IFTYPE` (station 2 / monitor 6) and
`SET_MONITOR_CHANNEL` events and the `narf_netif_set_link_layer` /
`narf_netif_monitor_*` exports, the path `mt76.ko` uses. MONITOR (mode bit
4) is advertised exactly when the built-in one is: Gen3 on
`monitor_session::supported`, Gen2 on `Owner::monitor_capable` (the API77
ABI tuple is read at NVM time without retaining an AP consumer, so the
module's station paths are unchanged). The role switch is down-only and is
refused while associated, suspended, with a capture running or a station
owner mid-operation; entering keeps cfg80211's default chandef unless a
channel is kept. `SET_MONITOR_CHANNEL` is validated by `monitor_wire::Plan`
against the NVM. On administrative UP with the radiotap link layer the
service step starts the listener (Gen3 `Session::start_listener`, Gen2
`Owner::monitor_start` with no power source) after a restart when the
transport is stopped, and only after its receipts takes the kernel capture
token. REPLY_RX_MPDU_CMD and RX_NO_DATA_NOTIF captures (§3.110, §3.114) go
to AF_PACKET. DOWN, mode change, system suspend or a failure retire the
token and run the bounded transport stop; the next listener or station
operation restarts the firmware. A failed start is not retried until DOWN
or a new channel. Scan and connect are refused (`-EBUSY`) in monitor mode,
as built in. The module registers `ext::MONITOR_FLAGS`
(drivers/wireless/specification/spec.md §4.1): the shell then takes a
MONITOR_FLAGS mask of CONTROL / OTHER_BSS only (`monitor_wire::flags_supported`).

**Not covered.** Injection (§3.112 / §3.113): the KABI has no monitor TX
hook, so the listener holds no emission program. The MU-MIMO air sniffer
(§3.117): the host carries no MU_MIMO_GROUP_DATA / follow address. Tests
(unexecuted): `wireless/module-host`
`smoke_module_host_monitor_flags_follow_ext_flags`; the module listener
itself is reached only through the module loader.

### 3.163 6 GHz further links (B27, Sc/Bz MLD; implementation, validation pending)

**Linux source.** mac80211 mlme.c `ieee80211_mgd_assoc` (every affiliated
link, `ieee80211_determine_our_sta_mode` per link) and
`ieee80211_assoc_config_link`; mld mac80211.c `iwl_mld_assign_vif_chanctx`
and power.c `iwl_mld_send_ap_tx_power_constraint_cmd`; link.c
`iwl_mld_get_link_grade`, `iwl_mld_get_dup_beacon_rssi_adjust` and
`iwl_mld_get_psd_eirp_rssi_adjust` over mac80211's `link_conf->tpe`
(parse.c `ieee80211_parse_tpe`, mlme.c `ieee80211_rearrange_tpe_psd`);
scan.c `iwl_mld_int_mlo_scan_start`. Code: `sc_mlo_six.rs`,
`six_ghz_grade.rs`, `six_ghz_station::prepare_link`, `scan_api::mlo_channels`.

**Request and admission.** A 2.4/5 GHz MLD association now also requests
an affiliated 6 GHz link (`Admission::further_phy`). The link is admitted
from its own beacon as a 6 GHz association link is (§3.67:
HE/EHT span, host/NVM/MCC rule, AP power type, TPE). It needs the same
firmware contract: band in RX, native HE and AP_TX_POWER_CONSTRAINTS_CMD
v1. It is requested with its selected 6 GHz PHY (`MldLinkPhy::SixGhz`).
An accepted link's per-STA view refines the span
(`six_ghz_station::Profile::refine`), then the HE/EHT profiles, the HE
6 GHz PHY (bounded by the beacon's), MCC-limited QoS and the span's power
follow. NARF requests 6 GHz only when the association's SAE uses
hash-to-element.

**Activation.** The ordinary further-link order (§3.66). After LINK
MODIFY active, a 6 GHz link sends AP_TX_POWER_CONSTRAINTS_CMD (4:0xc v1)
with `link_id` set to its FW link id, before its group keys; firmware
takes a station's constraints only after activation.

**Selection.** `iwl_mld_get_link_grade` raises a nonzero 6 GHz beacon
RSSI before grading on the 5/6 GHz column. The increase is the
duplicated-beacon bonus (3 dB per bandwidth doubling), else the PSD/EIRP
gain of the used width over the primary 20 MHz (AP ceiling: 14 dBm for
VLP, else 23 dBm), else 4 dB. Widths up to 320 MHz are graded. The
internal MLO scan carries every usable link's channel in one request, a
6 GHz channel FORCE_PASSIVE with no 6 GHz general flags.

**Not covered.** Live TPE updates for an active 6 GHz further link
(mld BSS_CHANGED_TPE resends the constraints): the link keeps its
admission-time TPE, and its grade uses those elements. Further links when
the association link is on 6 GHz, on roaming, or for a P2P client.
Hunting-and-pecking SAE with a 6 GHz link. Tests (unexecuted):
`smoke_iwl_mld_6ghz_dup_beacon_rssi_adjust`,
`smoke_iwl_mld_6ghz_psd_eirp_rssi_adjust`,
`smoke_iwl_mld_6ghz_tpe_psd_rearrange`,
`smoke_iwl_mld_mlo_scan_mixes_6ghz_passive`
(`drivers/wireless/iwlwifi/mlo`).

### 3.176 iwlwifi.ko scheduled scan (B29, part; Gen3 idle station)

**Linux.** `iwl_mvm_mac_sched_scan_start` / `iwl_mld_mac80211_sched_scan_start`
(`iwl_*_sched_scan_start`: SCAN_OFFLOAD_UPDATE_PROFILES, SCAN_REQ_UMAC on
the scheduled UID), the MATCH_FOUND / iteration / SCAN_COMPLETE_UMAC
notifications (`ieee80211_sched_scan_results`,
`ieee80211_sched_scan_stopped`) and `iwl_*_scan_stop(SCHED)`.

**Host.** The `WIFI` host gains `ext::SCHED_SCAN`
(drivers/wireless/specification/spec.md §4.1, `narf_wireless::module_wire`):
the module reports its limits once (`SCHED_SCAN_SUPPORT`, with the
pass-all flag); nl80211 START/STOP_SCHED_SCAN become `SCHED_SCAN_START`
(the parsed request) and `SCHED_SCAN_STOP`; found BSSs arrive as
`SCHED_SCAN_RESULT` and are published by `SCHED_SCAN_RESULTS` into the
GET_SCAN cache before NL80211_CMD_SCHED_SCAN_RESULTS; a module-side end is
`SCHED_SCAN_STOPPED`. The module validates the request in its callback;
the firmware start runs afterwards, and its failure is reported as
STOPPED (built in, START waits for the receipt).

**Module.** The Gen3 radio reports the built-in limits
(`Device::scheduled_support`: 8 match sets, 20 SSIDs, 256 IE octets, two
plans of 65535 s / 254 iterations, every NVM channel, random address,
pass-all). The firmware steps are the built-in ones, now shared in
`scheduled_start.rs` (`sc_scheduled.rs` delegates to it): channels from the
request's frequencies (non-PSC 6 GHz removed), the masked random address,
the probe power and MCC for directed probes, the profiles and
SCAN_REQ_UMAC, the notification pass, and SCAN_ABORT_UMAC with its
terminal UID. A host request epoch makes a START that the host already
stopped a no-op, and retires a scan that outlived its request. A scan
or connect is refused (`-EBUSY`) while the scheduled scan runs, as built
in; system suspend ends it (reported as STOPPED). A malformed scan
notification stops the transport and ends the request.

**Not covered.** The associated (MLD serving-link) scheduled scan: its
RF authority (`mld_policy::ScanAuthority`) is bound to the built-in
device, so the module refuses a start while associated, as mvm does.
The Gen2 radio is §3.177, net-detect §3.178.
Tests (unexecuted): `wireless/module-wire`
`smoke_module_wire_sched_scan_records`; `wireless/module-host`
`smoke_module_host_sched_scan_follows_ext_flags`.


### 3.185 Firmware debug ini TLVs and the DRAM monitor (B28, part 2)

**Linux source.** iwl-dbg-tlv.c (`iwl_dbg_tlv_alloc` and its per-type
allocators, `iwl_dbg_tlv_init_cfg`, `iwl_dbg_tlv_alloc_fragments`,
`iwl_dbg_tlv_update_drams`, `iwl_dbg_tlv_apply_buffers`,
`iwl_dbg_tlv_send_hcmds`, `iwl_dbg_tlv_apply_config`,
`iwl_dbg_tlv_gen_active_trig_list`, `_iwl_dbg_tlv_time_point`), iwl-drv.c
(`enable_ini`, `domains_bitmap`), pcie/ctxt-info-v2.c
(`iwl_pcie_ctxt_info_dbg_enable`), pcie/gen1_2/trans.c
(`iwl_pcie_apply_destination_ini`). Code: `debug_ini.rs` (state, layouts),
`runtime_debug_ini.rs` (DMA fragments, device writes).

**Behaviour.** The firmware file's TLVs 0x1000005..0x100000a are kept
with Linux's default `enable_ini` (`ENABLE_INI`: always-on domain only),
version table and per-type checks; a rejected TLV marks the config
corrupted, which still counts as ini-valid. Time points: `EARLY` (before
the boot context is published, every start) builds the active trigger
lists once, allocates the DRAM monitor fragments of the first configured
location (Gen2 one DBGC1 fragment, AX210 up to DBGC3, Bz/Sc all; halving
retry, `min_size`), clears them on later starts, writes `iwl_dram_info`
into DBGC1's first fragment with capability 104, applies `EARLY` config
sets and gives DBGC1 to the firmware: Gen3 through the context-info
scratch (`EARLY_DEBUG_EN` plus the DRAM/SMEM/NPK destination bit,
`hwm_cfg` base/size/`ucode_preset`), Gen2 through
`MON_BUFF_BASE/END_ADDR_VER2` or `CSR_HW_IF_CONFIG_REG` bit 7 (SMEM).
`AFTER_ALIVE` (after ALIVE and the PNVM) sends `BUFFER_ALLOCATION`
(DEBUG_GROUP 0x8, capability 93 without 104) for the other fragments, the
TLV host commands and config sets; `POST_INIT` and `PERIODIC` follow the
op mode's init sequence (host commands; config at `POST_INIT`).
`FW_ASSERT` / `FW_HW_ERROR` (MSI-X `HW_ERR`) apply their config sets after
the error logs (§3.107); their host commands are not sent (the firmware is
dead). Config sets: periphery MAC (prph under NIC access), device memory,
CSR, `DBGC_DRAM_ADDR` (`iwl_dbgc1_info` into SMEM) and
`PERIPH_SCRATCH_HWM`. The fragments live with the transport's DMA
resources and survive restarts. Both builds. The always-on TLVs of the
shipped AX200/AX210/Bz/Sc images are regions and triggers (plus Bz/Sc
assert config sets); their buffer allocations and host commands sit in
preset domains, so by default no DRAM monitor is allocated, as in Linux.

**Not covered.** The external `iwl-debug-yoyo.bin` and the `enable_ini`
presets (no module parameter; `debug_ini::ini_domains` mirrors their
domain selection), the legacy (non-ini) monitor Linux allocates on Gen3
when no ini TLV is valid, the time points NARF has no hook for (TX/assoc
failures, missed beacons, D3, scan, EMLSR, user trigger), periodic
trigger timers. Trigger collection is §3.186. Tests (unexecuted):
`smoke_iwl_debug_ini_tlv_alloc_follows_linux`,
`smoke_iwl_debug_ini_active_triggers_and_init_cfg`,
`smoke_iwl_debug_ini_dram_monitor`, `smoke_iwl_debug_ini_config_sets`
(`drivers/wireless/iwlwifi/fw_dump`).

### 3.153 Station management frame registration and TX (B18 prerequisite; Gen2 and Gen3 station netdevs, implementation, validation pending)

Linux: net/wireless/mlme.c (`cfg80211_mlme_register_mgmt`,
`cfg80211_rx_mgmt_ext`, `cfg80211_mlme_mgmt_tx`), net/mac80211/offchannel.c
(`ieee80211_mgmt_tx`, `ieee80211_mgmt_tx_cancel_wait`), net/mac80211/rx.c
(`ieee80211_rx_h_action`, `ieee80211_drop_unencrypted_mgmt`,
`ieee80211_rx_h_userspace_mgmt`), net/mac80211/main.c
(`ieee80211_default_mgmt_stypes`), mvm/mac80211.c `iwl_mvm_mac_tx` (no
station and not off-channel: through the AP station), mld/tx.c
`iwl_mld_get_tx_queue_id` (a station frame without a station TXQ that is
not off-channel is dropped).

The managed (iftype 2) netdevs of both generations let nl80211 own
REGISTER_FRAME (`mgmt_rx_stypes` = Action | Authentication | Probe Request,
wireless spec §3.1) and opt into the native station FRAME
(`async_radio_management_tx_control`). RX (`station_frames.rs`): an Action
frame from the AP that no station handler consumes (mac80211's
`ieee80211_rx_h_action` set: Block Ack, HT, SA Query Request, spectrum
measurement / channel switch, (protected dual of) public ECSA, VHT
operating mode / group ID, the station's Protected EHT actions) is handed
to `nl80211::rx_mgmt` with its decrypted body, the header keeping the
Protected bit (an MLO AP's link addresses become MLD addresses); under PMF
a robust frame must be protected (Gen3 `robust_unicast_body`, Gen2 station-0
decryption and the management PN), a non-robust one may be clear. From
another transmitter only Public, Self-Protected and Spectrum Management
Action frames and Authentication frames (PASN) to us pass. Frames are
collected in the receive pass (Gen3 `Connection`, Gen2 data owner) and
delivered after the native locks are released. TX: `cfg80211_mlme_mgmt_tx`'s
station checks run in nl80211; `ieee80211_mgmt_tx`'s routing without a
remain-on-channel follows (unassociated: -EINVAL without a channel, -EBUSY
with one; a channel other than an operating link's: -EBUSY; MLO to a peer
other than the AP MLD: -EBUSY); the frame then goes out on the AP station's
management queue with the driver's sequence number, the Protected bit for a
robust frame under PMF with a pairwise key, the management rate (lowest
basic OFDM rate for NO_CCK at 2.4 GHz), and MLD-to-link address projection
to the AP MLD; on mld (Bz/Sc) a frame to a non-AP peer reports no ACK
unsent, on mvm (AX210, AX200/AX201) it goes through the AP. Gen3 runs it as
ordered control work (waiting for the slot), Gen2 as an owner operation in
`DataPrepared`; FRAME_TX_STATUS carries the firmware's ACK and the cookie.
FRAME_WAIT_CANCEL is accepted and answers -ENOENT (no frame waits
off-channel).

Not covered: off-channel FRAME (no station remain-on-channel: HOT_SPOT_CMD /
ROC_CMD with an AUX station), so WIPHY_FLAG_OFFCHAN_TX and DURATION stay
unadvertised; returning an unclaimed Action frame with the 0x80 category bit
(`ieee80211_rx_h_action_return`); frames from non-AP transmitters on an MLO
link; Probe Request delivery (registered, never passed by the station MAC
filter, as on Linux mvm); `iwlwifi.ko`. Tests (unexecuted):
`wireless/mgmt_rx` `smoke_nl80211_mgmt_register_rules`,
`smoke_nl80211_mgmt_release_and_purge`, `smoke_nl80211_mgmt_send_layout`,
`smoke_nl80211_station_frame_checks`; `drivers/wireless/iwlwifi/frames`
`smoke_iwl_station_frames_rx_classification`,
`smoke_iwl_station_frames_tx_route`,
`smoke_iwl_station_frames_tx_frame_and_rate`,
`smoke_iwl_station_management_rx_collection`.

### 3.177 iwlwifi.ko Gen2 scheduled scan (B29, part; AX200/AX201 idle station)

**Linux.** `mvm/scan.c::iwl_mvm_sched_scan_start` (SCAN_OFFLOAD_UPDATE_PROFILES_CMD
with `iwl_umac_scan_get_max_profiles` profiles, SCAN_REQ_UMAC on the
scheduled UID), `iwl_mvm_rx_umac_scan_iter_complete_notif` /
`iwl_mvm_rx_scan_match_found` (`ieee80211_sched_scan_results`),
`iwl_mvm_rx_umac_scan_complete_notif` (`ieee80211_sched_scan_stopped`),
`iwl_mvm_scan_stop(SCHED)`, and `iwl_mvm_check_running_scans` (a host scan
stops the scheduled one, `notify = true`).

**Module.** `module/mvm_scheduled.rs` runs the built-in API77 owner
(`mvm_scheduled.rs`, now compiled in both builds) over the §3.176 host
surface. The limits are `Device::scheduled_support`'s: 8 match sets with
SCAN_OFFLOAD_UPDATE_PROFILES v3 else 11, 20 SSIDs, 256 IE octets, two plans
of 65535 s / 254 iterations, every NVM channel, random address, pass-all.
START is admitted for an idle Configured (or failed: restarted first)
owner with valid profiles and channels (the request's frequencies, else the
NVM channels the domain lets the station receive on) and runs
`scheduled_start_using` under the passive channel-policy fence, with the
scan power program only for directed probes. While it runs, the service
polls only the scan (`scheduled_tick`): matches are published (and kept for
a `CONNECT` without BSSID) only while the scan's receive fence holds, a
firmware completion ends the request, a failed poll fails the station.
As built in (`ensure_scheduled_stopped`), a host scan, a join, a close or
system sleep stops the scan first (SCAN_ABORT_UMAC and its terminal UID),
reported as `SCHED_SCAN_STOPPED`; a failed stop leaves the station for the
restart. The host request epoch replaces the built-in scan generation.

**Not covered.** The associated scheduled scan (mvm idle-only as built in).
Tests: none new (the wire and host records are §3.176's).

### 3.164 MLO channel switch following (B27, Sc/Bz MLD; implementation, validation pending)

**Linux source.** mac80211 `mlme.c` `ieee80211_sta_process_chanswitch`
(per link, `IEEE80211_CSA_SOURCE_OTHER_LINK`),
`ieee80211_mgd_check_cross_link_csa`,
`ieee80211_sta_other_link_csa_disappeared`, `ieee80211_csa_switch_work`
(inactive link), `link.c` `ieee80211_set_active_links` (switch work queued
for a link deactivated during its CSA); iwl mld `mac80211.c`
`iwl_mld_pre_channel_switch` / `_abort_channel_switch` /
`_post_channel_switch`, `link.c` `iwl_mld_change_link_in_fw`
(`silent_deactivation` -> `block_tx`), `mlo.c`
`iwl_mld_emlsr_disallowed_with_link` (`csa_active`), `notif.c`
`iwl_mld_handle_channel_switch_start_notif` / `_error_notif`; cfg80211
`nl80211_ch_switch_notify` (MLO_LINK_ID). Code: `connection_mlo_csa.rs`,
`connection_csa.rs` (per-link `LinkState`), `csa.rs` (`process_link`,
`rnr_link_channel`, `switch_delay_ms`), `sc_mlo.rs`
(`switch_link_channel`, `deactivation`, `Binding::with_link_channel`),
`sc_mlo_assoc.rs` (`ValidLink::switch_channel`).

**Behaviour.** The §3.93 owner is installed for an MLD association whose
association link is on 2.4/5 GHz, and every 2.4/5 GHz valid link keeps its
own CSA state. Sources: the link's own beacon, its per-STA profile in any
other active link's Basic MLE (no profile is "no CSA"), and CSA actions
on the receiving link. A switch starting in EMLSR exits EMLSR
(EXIT_CSA, with its prevention bookkeeping), keeping the primary link or
the other link when the primary switches with quiet; a link left under a
quiet CSA is deactivated with LINK MODIFY `block_tx = 1` (byte 32). Link
selection marks a `csa_active` link as disallowed for EMLSR.
CHANNEL_SWITCH_START_NOTIF (v3 link id) and _ERROR_NOTIF are routed by FW
link owner; a start for a link without a known CSA is cancelled with that
id. An active link switches on the start notification: the association
link as §3.93 (also moving the binding's channel and the retained
association-link bodies), a further link on its own PHY id (LINK
deactivate, PHY REMOVE/ADD, its per-link TX power, LINK RATES_INFO then
ACTIVE, its link STA's TLC) with its PHY, power and channel re-derived
from its own elements; the first beacon on the new channel posts it. An
inactive link (including one deactivated during its CSA) takes the new
chandef at `(max(count,1)-1) * beacon_int` TU without firmware commands.
An inactive link's announcement that vanished from the profile is aborted
when the reporting beacon's RNR shows the link on another channel; no RNR
entry (or an operating class without a band) disconnects. nl80211
CH_SWITCH_STARTED_NOTIFY / CH_SWITCH_NOTIFY carry `NL80211_ATTR_MLO_LINK_ID`
(narf-wireless `nl80211::notify_link_channel_switch`) and a completed
switch refreshes the reported MLO links' channels. narf-wireless
`association::mlo::basic_profile_elements` returns a link's per-STA profile
elements.

**Not covered.** 6 GHz links (association or further) do not follow a CSA
(as the single-link 6 GHz owner). The software switch of an inactive link
uses the RNR only to detect an abort; TPE re-arrangement for the new
channel and DBE state do not exist. iwlwifi.ko's channel-switch report has
no link id. Tests (unexecuted): `smoke_iwl_csa_other_link_inactive_and_rnr`
(`drivers/wireless/iwlwifi/csa`),
`smoke_iwl_mld_silent_deactivation_and_link_channel`
(`drivers/wireless/iwlwifi/mlo`), `smoke_mld_cross_link_profile_elements`
(narf-wireless association).

### 3.165 MLO roaming (B27, Sc/Bz MLD; implementation, validation pending)

**Linux source.** mac80211 `mlme.c` `ieee80211_mgd_assoc` (an MLD roams
with a fresh multi-link association; `req->prev_bssid` becomes the
Reassociation Request's current AP, `ieee80211_send_assoc`), cfg80211
`CONNECT_REQ_MLO_SUPPORT`; IEEE 802.11be 9.4.1.13 (a non-AP MLD's Current
AP Address is the AP MLD's MLD MAC address). Code: `device_roam.rs`,
`connection.rs` `prepare_links`, narf-wireless `WirelessNetIface::roam_mlo`
and the nl80211 CONNECT dispatch.

**Behaviour.** A roam CONNECT that carries `NL80211_ATTR_MLO_SUPPORT` on an
MLO wiphy calls `roam_mlo` (default `roam`). The iwlwifi roam requests, as a
fresh MLO association does, every other affiliated link of the target's AP
MLD seen in the latest scan (`scan_candidates`); the native owner admits or
drops each one exactly as at association (`prepare_links` no longer skips
further links for a reassociation). The Reassociation Request carries the
per-STA profiles after its current-AP field (already offset there) and
names the old AP MLD's MLD address as the current AP when the old
association was an MLD (else the old BSSID). The new connection is built
fresh: binding, valid links, EMLSR/TTLM and the MLO scan selector start
from their defaults, as mac80211 rebuilds them, and an MLO roam reports
its links (`mlo_connection`).

**Not covered.** iwlwifi.ko roams without further links. A roam is still
disassociate-then-reassociate (no FT over the MLD). Tests (unexecuted):
`smoke_nl80211_connect_mlo_roam_uses_roam_mlo` (`wireless/nl80211`); the
request and admission paths are the association's (§3.163).

### 3.154 Hardware timestamps of TM/FTM frames (B18; Gen2 and Gen3 station netdevs, implementation, validation pending)

Linux: mvm/time-sync.c (`iwl_mvm_time_sync_config`, `iwl_mvm_time_sync_frame`,
`iwl_mvm_time_sync_msmt_event`, `iwl_mvm_time_sync_msmt_confirm_event`),
mvm/mac80211.c (`iwl_mvm_set_hw_timestamp`, `hw_timestamp_max_peers` with
`IWL_UCODE_TLV_CAPA_TIME_SYNC_BOTH_FTM_TM`), mvm/fw.c (resend in HW
restart), mld/time_sync.c and mld/mac80211.c (`hw_timestamp_max_peers = 1`,
notifications at version 1), fw/api/datapath.h, net/mac80211 rx.c / status.c
(`rx_tstamp`/`ack_tstamp` for `ieee80211_is_timing_measurement` /
`ieee80211_is_ftm`).

The station netdev advertises one timestamp peer on AX200/AX201 and AX210
with CAPA 108 and on Bz/Sc when both LEGACY_GROUP notifications
(WNM_80211V_TIMING_MEASUREMENT_NOTIFICATION 0x67,
..._CONFIRM_NOTIFICATION 0x68) are version 1; the configuration command
WNM_80211V_TIMING_MEASUREMENT_CONFIG_CMD (DATA_PATH_GROUP 0x4,
`iwl_time_sync_cfg_cmd` VER_1: protocols TM|FTM or 0, peer) must be
unlisted or version 1 (`time_sync.rs`). SET_HW_TIMESTAMP needs a peer
(-EOPNOTSUPP) and another peer while one is active is -ENOBUFS; the command
runs as Gen3 control work or a Gen2 owner operation and its result answers
the request. An active configuration is resent by the first maintenance
pass after a firmware restart. With the §3.153 paths, a Timing Measurement
(WNM-Unprotected action 1, at least 38 octets) or FTM (Public action 33, at
least 44 octets) frame from the peer is held until its measurement
notification (196 octets; peer and dialog token match, earlier held frames
are dropped) gives t2 (RX) and t3 (ACK TX); a sent one waits up to 100 ms
after its ACK status for the confirmation (36 octets) giving t1 (TX) and t4
(ACK RX), and reports without timestamps when none arrives. Times are GP2 in
10 ns units converted by the device's PHC (`ptp::adj_time`, §3.116) and
reach userspace in NL80211_CMD_FRAME and FRAME_TX_STATUS.

Not covered: the AP/GO and P2P interfaces (the timestamped frame paths are
the station's), off-channel FTM/TM frames (§3.153), the PTP context element
of the notification, `getcrosststamp` (WNM_PLATFORM_PTM_REQUEST_CMD), and
`iwlwifi.ko`. Native tests (passed on both architectures, 2026-12-03): `wireless/hw_timestamp`
`smoke_nl80211_set_hw_timestamp_parse`; `drivers/wireless/iwlwifi/time_sync`
`smoke_iwl_time_sync_layouts`, `smoke_iwl_time_sync_hold_and_config`.

### 3.166 MLO WoWLAN (B27/B26, Sc/Bz MLD; implementation, validation pending)

**Linux source.** iwl mld `d3.c` `iwl_mld_wowlan_config`
(`iwl_mld_block_emlsr_sync(IWL_MLD_EMLSR_BLOCKED_WOWLAN)` keeping the
primary link, one AP link STA), `iwl_mld_convert_mlo_keys`,
`iwl_mld_mlo_rekey`, `iwl_mld_update_sec_keys`, `iwl_mld_wowlan_resume`
(`iwl_mld_unblock_emlsr`); fw/api `d3.h` `struct iwl_wowlan_mlo_gtk`,
`enum iwl_wowlan_mlo_gtk_flag`/`_type`, `WOWLAN_MAX_MLO_KEYS`. Code:
`connection_mlo_wowlan.rs`, `connection_wowlan.rs`, `mld_d3.rs`
(`mlo_gtks`), `mvm_d3.rs` (`MloGtk`).

**Behaviour.** An MLD association is WoWLAN-eligible while its association
link is active and is the primary (or only) link. Suspend blocks EMLSR
(WOWLAN) keeping the primary, applies the single-link set before
WOWLAN_CONFIGURATION, and requires the association link alone (STA 0)
afterwards. WOWLAN_INFO v5/v6 `mlo_gtks` (at most 18) are decoded
(key id bits 1-3, link id 4-7, type 8-9, little-endian PN). When the GTK was
rekeyed, after the active link's ordinary GTK/IGTK adoption, each MLO key of
a valid inactive link replaces that link's GTK (id 1..3) or IGTK (4/5) with
the cipher and length of the key it rekeys and its PN as the RX floor (no
firmware command: the link has no STA); out-of-range entries, active or
unknown links are skipped. A kept connection unblocks EMLSR (a fully
unblocked EMLSR rescans).

**Not covered.** A primary-link switch (a further link serving alone) takes
the ordinary suspend: the native WoWLAN owner holds only the association
link's counters and keys. BIGTK (single-link or MLO) has no host owner and
fails closed / is skipped. Tests (unexecuted): `smoke_mld_d3_info_v3_v5_v6_layouts`
extended with the MLO GTK decode (`drivers/wireless/iwlwifi/d3`).

### 3.167 EMLSR exits on link signal; low latency in link selection (B27, Sc/Bz MLD; implementation, validation pending)

**Linux source.** iwl mld `stats.c` `iwl_mld_process_per_link_stats`,
`iwl_mld_update_link_sig`; `mlo.c` `iwl_mld_get_emlsr_rssi_thresh`,
`iwl_mld_exit_emlsr`, `iwl_mld_channel_load_allows_emlsr`
(`iwl_mld_vif_low_latency`); `constants.h`
`IWL_MLD_LOW_RSSI_MLO_SCAN_THRESH`, `IWL_MLD_LOW_RSSI_THRESH_*`; fw/api
`stats.h` `struct iwl_stats_ntfy_per_link`. Code:
`connection_mlo_signal.rs`, `sc_emlsr.rs` (`per_link_signals`,
`Emlsr::link_signal`), `connection_ps.rs` (`traffic_low_latency`).

**Behaviour.** Each STATISTICS_OPER_NOTIF (v3/v4 exact sizes) of a
multi-link association reads `per_link[fw_id].beacon_filter_average_energy`
for every owned FW link (signal = -energy; zero is skipped). Outside EMLSR a
signal below -72 dBm requests an internal MLO scan; in EMLSR a link below
the low EMLSR threshold of its width exits EMLSR (`EXIT_LOW_RSSI`, with the
prevention bookkeeping) keeping the other active link. Link selection passes
the traffic low-latency state (low_latency.rs) to the channel-load rule, so
a low-latency vif is allowed EMLSR whenever the primary's load clears the
minimum.

**Not covered.** The channel-load triggers are §3.168; RFI has no EMLSR
trigger in Linux 7.3/7.4 mld (`IWL_MLD_EMLSR_EXIT_RFI` is only declared); low-latency
causes other than traffic do not exist natively. Tests (unexecuted):
`smoke_iwl_mld_link_signal_low_rssi_exit_and_rescan`
(`drivers/wireless/iwlwifi/mlo`).

### 3.168 EMLSR and link-selection triggers on channel load (B27, Sc/Bz MLD; implementation, validation pending)

**Linux source.** iwl mld `stats.c` `iwl_mld_handle_stats_oper_notif`,
`iwl_mld_fill_chanctx_stats`; `mlo.c` `iwl_mld_emlsr_check_chan_load`,
`iwl_mld_chan_load_update_iter`, `iwl_mld_get_min_chan_load_thresh`,
`iwl_mld_retry_emlsr`, `_iwl_mld_exit_emlsr`
(`iwl_mld_clear_avg_chan_load_iter`); `link.c`
`iwl_mld_chan_load_requires_scan` (`link_chan_load_thresh_tbl`),
`iwl_mld_get_chan_load_by_others`, `iwl_mld_get_chan_load_from_element`;
`constants.h` `IWL_MLD_EXIT_EMLSR_CHAN_LOAD`. Code:
`connection_mlo_signal.rs` (`phy_loads`), `sc_emlsr.rs`
(`chan_load_requires_scan`, `Emlsr::chan_load_check`).

**Behaviour.** STATISTICS_OPER_NOTIF is processed in Linux order: per-link
signals (§3.167), then per-PHY load. Each PHY with a channel context and an
accepted load updates `avg_channel_load_not_by_us` and runs the check for a
multi-link association. Every active link on that PHY whose beacon carries a
BSS Load element moves through levels 1–3 (enter at 45/70/85 %, keep down
to 40/65/80 %); a level-up requests an internal MLO scan (in EMLSR only for
the primary link). On the primary's PHY, EMLSR exits (`EXIT_CHAN_LOAD`,
prevention bookkeeping, keep the primary) when the primary's BSS Load
utilisation minus our own load is below 2 %; outside EMLSR, the average
crossing the width's minimum (10/7/5 %), 25, 40 or 50 % retries EMLSR (an
internal MLO scan when EMLSR-capable and unblocked). A link's level restarts
at none each time it is activated. Any EMLSR exit zeroes every PHY's
average before its next use. The element comes from the newest Beacon an
internal MLO scan saw for that link (cfg80211 `bss->beacon_ies`), else the
beacon the link was admitted from.

**Not covered.** Beacons heard outside the internal MLO scan (user scans,
the live beacon of a changed CRC) do not refresh a link's BSS Load. Tests
(unexecuted): `smoke_iwl_mld_chan_load_levels_and_emlsr_triggers`
(`drivers/wireless/iwlwifi/mlo`).

### 3.178 iwlwifi.ko WoWLAN net-detect (B29, part; Gen2 and Gen3)

**Linux.** `mvm/d3.c::{__iwl_mvm_suspend,iwl_mvm_netdetect_config,__iwl_mvm_resume,iwl_mvm_query_netdetect_reasons}`
(AX200/AX201 and AX210), `mld/d3.c::{iwl_mld_wowlan_suspend,iwl_mld_netdetect_config,iwl_mld_wowlan_resume,iwl_mld_process_netdetect_res}`
(Bz/Sc); `nl80211_parse_wowlan_nd` with the wiphy's scheduled-scan limits
and `max_nd_match_sets`.

**Host.** `WOWLAN_SUPPORT` carries `max_nd_match_sets` in its formerly
reserved byte 3 and the ND random-address flag as 0x20 (old modules send
zero: no net-detect). With match sets the shell answers
`wowlan_net_detect_limits` with the module's `SCHED_SCAN_SUPPORT` and that
match count (the trait's low-power profile without one). `SET_WOWLAN`
gains trigger 0x08: the `nd_config` follows the patterns as the
`SCHED_SCAN_START` record (drivers/wireless/specification/spec.md §4.1).

**Module.** Both radios advertise the built-in D3 surface's net-detect
(`mvm_d3::support` / `mld_d3::Api::support`: the match sets of the
admitted SCAN_OFFLOAD_UPDATE_PROFILES version, ND random address).
`SET_WOWLAN` re-validates with `Wake::from_config` as built in. A system
suspend of an unassociated station with `nd_config`:

- Gen2 (`module/mvm_net_detect.rs`): the ordinary close (which also ends a
  scheduled scan, §3.177), the channels of `net_detect_channels`, then
  `Owner::net_detect_suspend` (scheduled start, D3_CONFIG_CMD, D3
  transport) under the passive channel fence, with the scan power program
  only for directed probes. Resume: `Owner::net_detect_resume`; a kept
  idle station continues without a restart.
- Gen3 (`module/net_detect.rs`): a running scheduled scan stops (reported
  STOPPED), the scheduled-start preflight, `scheduled_start::firmware_start`,
  D3_CONFIG_CMD (mvm 10 s, mld zeroed) and the D3 transport. Resume: the
  D3 exit, notifications, match report and mvm scan stop, now shared with
  the built-in device in `mld_net_detect_d3.rs` (`mld_net_detect.rs`
  delegates).

A failed D3 entry stops the transport and aborts the suspend; any other
resume outcome restarts the station, as built in.

**Not covered.** The wake report is kept, not delivered (as built in);
the built-in gaps of §3.181 (query-based results, the resume's D3
power/regulatory updates, 11-profile Gen3 firmwares). Tests (unexecuted):
`wireless/module-wire` `smoke_module_wire_wowlan_net_detect_records`;
`wireless/module-host` `smoke_module_host_wowlan_net_detect_limits`.

### 3.186 Region-based firmware error dump (B28, part 3)

**Linux source.** fw/dbg.c (`iwl_fw_error_ini_dump`,
`iwl_dump_ini_file_gen`, `iwl_dump_ini_trigger`,
`iwl_dump_ini_dump_regions_prep`, `iwl_dump_ini_mem_prep`,
`iwl_dump_ini_mem`, `iwl_dump_ini_info`, `iwl_dump_ini_region_ops`,
`iwl_fw_dbg_ini_collect`, `iwl_fw_dbg_collect_sync`), iwl-dbg-tlv.c
(`iwl_dbg_tlv_tp_trigger`), fw/error-dump.h, drivers/base/devcoredump.c.
Code: `fw_ini_dump.rs` (file format, region collectors),
`runtime_debug_ini.rs` (`debug_sync_time_point`, device reads),
`fw_coredump.rs` (the file).

**Behaviour.** At `FW_ASSERT` / `FW_HW_ERROR` (after the error logs of
§3.107) and `HOST_ALIVE_TIMEOUT` (ALIVE not received), each active
trigger of the time point (§3.185) with occurrences left fires once,
synchronously: the regions of its mask minus the unsupported ones, in id
order, with the verbose dump type (a v2+ region needs the `NO_LIMIT`
policy), PHY-periphery regions only at `FW_ASSERT`, all read under one
NIC-access grab (NIC-access regions are dropped without it). Collectors:
internal (SMEM) and DRAM monitor buffers with their monitor-pointer header
(per-family `mon_*_regs`), LMAC/UMAC error tables, special device memory,
device memory, periphery MAC/PHY (WMAL indirect)/MAC range/PHY range/SNPS
DPHYIP, CSR, PCI config space (built-in only), DBGI SRAM, paging blocks
and the response/notification packet when one is given. The file is
Linux's: `iwl_fw_ini_dump_file_hdr` (barker 0x14789633), the dump-info
TLV (time point, reason, versions from ALIVE, `CSR_HW_REV` type/step,
`CSR_HW_RF_ID` fields, monitor mode, regions mask, build tag, debug
config names), then one TLV per collected region. Built in, the dump
becomes `/sys/kernel/debug/iwlwifi/<pci device>/devcoredump` (read-only,
`CAP_SYSLOG`, one dump per device kept for devcoredump's 5 minutes, a
newer dump dropped meanwhile); the module logs its size. Both builds
collect.

**Not covered.** TXF/RXF and DRAM_IMR regions; the reset handshake
(`RESET_DURING_ASSERT`, `SPLIT_DUMP_RESET`: all regions are read in one
pass); the consecutive-trigger window, dump delay and the worker queue
(collection is synchronous); stop/restart of recording,
`DUMP_COMPLETE_CMD`, `reset_fw` policy (NARF always restarts) and the
NMI for `STOP_FW_ONLY`; triggers at the other time points (§3.185); the
Bz CNVI MAC step (`hw_step` is `CSR_HW_REV & 0xf`); devcoredump's
write-to-delete; the legacy (non-ini) `iwl_fw_error_dump`. Tests
(unexecuted): `smoke_iwl_fw_ini_dump_file_layout`,
`smoke_iwl_fw_ini_dump_collection_rules`
(`drivers/wireless/iwlwifi/fw_dump`).

### 3.187 BIOS boot configuration: DSBR, STEP, ECKV and WPFC (B23, part)

**Linux source.** fw/regulatory.h `iwl_bios_setup_step` (DSBR
`FW_MODIFIED_URM` bit 8, `PERMANENT_URM` bit 9), fw/uefi.c
`iwl_uefi_get_step_table` / `iwl_uefi_step_parse`, mld/mld.c
`iwl_mld_configure_trans` (ECKV `ext_32khz_clock_valid`), mvm/ops.c,
pcie/ctxt-info-v2.c `iwl_pcie_ctxt_info_v2_alloc` (`control_flags_ext`,
`step_cfg`), mld/regulatory.c + fw/regulatory.c
`iwl_bios_get_phy_filters` and mld/phy.c `iwl_mld_send_phy_cfg_cmd`.
Code: `bios.rs` (`boot_config`), `mld_platform.rs` (`boot_config_for`),
`runtime_mld_power.rs` (`bios_boot_config`), `runtime.rs`
(`write_scratch_bios`, PHY_CONFIGURATION).

**Behaviour.** At the first Gen3 start the transport reads, after the
UEFI lock check (GLAI) as the op modes do at start, and keeps across
restarts: DSBR on integrated Bz/Sc (its URM bits become
`control_flags_ext` bits 4/5), the UEFI STEP table on AX210 and later
(revision 1 only; `step_cfg` `mbx_addr_0/1`), ECKV on Bz/Sc
(`32KHZ_CLK_VALID`, bit 8; AX210 uses the POWER_TABLE flag instead,
§3.184) and, on Bz/Sc, WPFC (UEFI then ACPI) as PHY_CONFIGURATION v3's
`phy_specific_cfg`. These are written into the context-info scratch
before it is published. Gen2 (context-info v1) has none of these fields
and mvm unified images send no PHY_CONFIGURATION. The module acquires the
same boot configuration through its bound-device BIOS KABI (§3.179).

**Version-specific applicability.** Linux 7.3 consumes the BIOS puncturing value
only in LARI_CONFIG (`bios_wcpe_hdr`, already sent, §3.100);
`iwl_puncturing_is_allowed_in_bios` has no caller there. The original Linux
7.2 parity reference still calls it from `mld/mcc.c`: FM follows the BIOS
US/Canada enable bits, while WH disallows puncturing in those countries.
NARF currently advertises no puncturing; enabling it must preserve that
7.2 policy or explicitly select the later reference's behavior. SAR profile
selection: the AX200/AX210 unified images select profile (1, 1) at
init only (`iwl_mvm_sar_init`, already sent); the D3 reselect is for
non-unified images; mld has no selection.

**Not covered (rest of B23).** WRDD as a regulatory hint (Linux's
`iwl_m{vm,ld}_init_mcc` MCC_UPDATE with `MCC_SOURCE_BIOS` at the first
regulatory setup; NARF's per-operation MCC flow has no init hook yet),
the UEFI OEM PNVM (`iwl_uefi_get_pnvm` for non-Intel SKUs) and the
reduced-power image (`iwl_uefi_get_reduced_power`, scratch
`reduce_power_cfg`). Tests (unexecuted):
`smoke_iwl_bios_boot_config_follows_linux`
(`drivers/wireless/iwlwifi/bios`).


### 3.179 iwlwifi.ko BIOS acquisition and publication (B29, part)

The module reuses `bios.rs`, `mld_power.rs`, `bios_cmd.rs` and
`runtime_mld_power.rs` for both Gen2 and Gen3. Its `module/bios_platform.rs`
adapter replaces the former no-table owner with the bound PCI device's
`narf_pci_firmware_query` KABI (drivers spec §3.4; module authoring guide).
The kernel's fixed ACPI/Intel Wi-Fi DSM selectors use the exact-endpoint
delegated Power facade; fixed EFI name/GUID pairs provide the same optional
UEFI-first/ACPI-fallback reads, lock check and SMBIOS DMI policy as built in.
AML values use a bounded kernel-free decoder, sized for EWRD's larger tree.
Each AML query evaluates its method once; the adapter never retries it for
sizing. EFI retains the runtime service's standard GetVariable protocol.

Firmware lookup runs outside the bus context lock. Output publication checks
the current owner/token and retains the original probe grant through the
copy, rejecting revocation, retirement and replacement. Missing tables stay
optional; ACPI authority, ambiguity and execution errors remain distinct.
The shared owner publishes LARI, SAR/geo, PPAG, TAS, SGOM and AP-type commands
through correlated transport receipts with the same version/capability and
cancellation rules as built in. ECKV/DSBR/STEP/WPFC boot settings and the SPLC
cTDP input are shared too. MEI remains absent in the module, as a Linux build
without CONFIG_IWLMEI. BIOS inputs do not create RF authority.

Tests: `modules/pci-firmware` covers EWRD-sized AML, malformed and oversized
trees, single execution, native exact-endpoint AML/DSM effects, optional
absence, firmware failure, foreign tokens, revoked endpoint/Power grants
and rejection after context replacement. The real `.ko` loader test and
both architecture builds cover the new import. Physical firmware/RF
acceptance remains pending. Other B23 gaps in §3.187 remain open.

### 3.155 Gen2 TDLS discovery protection by time event (B3 gap; AX200/AX201 station)

Linux: mvm/tdls.c `iwl_mvm_mac_mgd_protect_tdls_discover` (without
`IWL_UCODE_TLV_CAPA_SESSION_PROT_CMD`), mvm/time-event.c
`iwl_mvm_protect_session`, fw/api/time-event.h (`iwl_time_event_cmd`
MAC_TIME_EVENT_CMD_API_S_VER_2, `iwl_time_event_resp`, `iwl_time_event_notif`).

When API77 firmware lacks CAPA 54, a TDLS discovery request (§3.152)
uses TIME_EVENT_CMD (LONG_GROUP 0x29; unlisted or version 2):
MAC 0/color 0, FW_CTXT_ACTION_ADD, `TE_BSS_STA_AGGRESSIVE_ASSOC`, apply now,
`max_delay` 100 TU, interval 1, one repeat, no fragments, policy
HOST_EVENT_START | HOST_EVENT_END | START_IMMEDIATELY, for
`2 * dtim_period * beacon_int` TU. Protection state is initialized before
discovery even when no TDLS peer exists yet. An exact successful response
for the requested event/MAC retains the firmware UID; only an exact
notification with that UID and MAC completes the bounded wait. Foreign
notifications remain queued. Failure or HOST_EVENT_END retires that UID;
replacement and disassociation remove an outstanding event before dropping
its ownership. Transport and current link-power failures propagate; event
refusal or a late start lets discovery proceed, as Linux does.

Unlike Linux's sufficient-duration reuse, a repeated request replaces an
outstanding event. Gen3 keeps session protection. Tests:
`drivers/wireless/iwlwifi/tdls`
`smoke_iwl_mvm_tdls_discovery_time_event_layout`,
`smoke_iwl_mvm_tdls_time_event_ownership` and
`smoke_iwl_mvm_tdls_first_discovery_native_event` (actual command/RX queues,
no preinstalled peer, foreign UID preserved, acknowledged removal).
These tests passed on x86_64 and aarch64 on 2026-12-03; firmware/RF
acceptance remains separate.

## 4. References

- Linux `drivers/net/wireless/intel/iwlwifi/`
- Intel product briefs for AX200, AX210, etc.
- IEEE Std 802.11-2020.
