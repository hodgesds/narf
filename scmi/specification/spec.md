# scmi — Specification

> Status: **v0.1** (Stage 3 draft). Clean-room SCMI control
> for ARM-style platform management.

## 1. Purpose & scope

**Owns:**
- **SCMI Protocol implementation** — Clock, Power Domain, Performance, and Sensor protocols.
- **SCMI Message construction** — format and parse SCMI messages over a transport.
- **Platform Management** — abstract interface for clocks, power domains, and performance states.

**Does NOT own:**
- Device-specific logic — handled by drivers consuming SCMI capabilities.

The wire implementation lives with the firmware codecs
(`firmware/src/scmi*.rs`: framing, base/clock/voltage/performance
client, provider-registration decisions) and the transport
execution, DT discovery, and clock/regulator framework
providers in `drivers/platform/src/scmi.rs` (#1051). Mailbox
controllers register their doorbell by DT phandle; an SCMI
node whose controller has not registered defers its probe.
Provider registration is gated on base-protocol discovery:
protocols the firmware does not list never register.

A message lies in shared memory. What tells the firmware of it:

| Compatible | Doorbell |
|------------|----------|
| `arm,scmi` with `arm,mhu`, `arm,mhu-doorbell` (`arm_mhu.rs`) | a bit of Arm's MHU |
| `arm,scmi` with `arm,mhuv2-tx`, `arm,mhuv2-rx` (`arm_mhuv2.rs`) | a bit of a doorbell window of the MHUv2 |
| `arm,scmi-smc`, `arm,scmi-smc-param`, `qcom,scmi-smc` (`scmi_smc.rs`) | an SMC or HVC, which needs SMCCC 1.1 |

The performance protocol sets the frequencies of the CPUs
(`scmi_cpufreq.rs`, `power/` §3.2), by messages or through fast
channels (`scmi_perf_ops.rs`). A second mailbox and shared memory
carry what the firmware says by itself, of which the limits of a
performance domain are used (`scmi_notify.rs`).

As in Linux v7.4, a tree with two nodes for one protocol is refused
(`scmi_chan_setup`), and so is an MHUv2 whose receiver is not awake
within a second (`mhuv2_tx_init`).

## 2. Assumptions
- A transport mechanism (SMC, Mailbox, or Shared Memory) is available.
- The platform firmware implements the SCMI specification (ARM DEN0056).

## 3. Public interface

### 3.1 Clock Management
```rust
pub trait ScmiClock {
    async fn get_count(&self) -> Result<u32, ScmiError>;
    async fn get_attributes(&self, clock_id: u32) -> Result<ClockAttributes, ScmiError>;
    async fn set_rate(&self, clock_id: u32, rate: u64) -> Result<(), ScmiError>;
    async fn get_rate(&self, clock_id: u32) -> Result<u64, ScmiError>;
    async fn enable(&self, clock_id: u32, enable: bool) -> Result<(), ScmiError>;
}
```

### 3.2 Power Domain Management
```rust
pub trait ScmiPowerDomain {
    async fn get_count(&self) -> Result<u32, ScmiError>;
    async fn get_attributes(&self, domain_id: u32) -> Result<PowerDomainAttributes, ScmiError>;
    async fn set_state(&self, domain_id: u32, state: u32) -> Result<(), ScmiError>;
    async fn get_state(&self, domain_id: u32) -> Result<u32, ScmiError>;
}
```

### 3.3 Performance State Management
```rust
pub trait ScmiPerformance {
    async fn get_count(&self) -> Result<u32, ScmiError>;
    async fn get_attributes(&self, domain_id: u32) -> Result<PerfAttributes, ScmiError>;
    async fn set_level(&self, domain_id: u32, level: u32) -> Result<(), ScmiError>;
    async fn get_level(&self, domain_id: u32) -> Result<u32, ScmiError>;
}
```

## 4. Invariants & safety properties
- Capability-based access ensures only authorized tasks can modify platform states.
- Transport exchanges are bounded polls on the SMT channel-free
  bit, serialised on the instance handle lock; a wedged SCP
  surfaces as a transport error, never an unbounded spin.
- Clock/voltage providers register only for protocols the
  firmware lists in base discovery and the tree describes.

## 5. Architecture notes
- The subsystem provides traits that are implemented by the SCMI protocol engine.
- Communication with firmware is decoupled from the protocol logic via a transport abstraction.

## 6. Dependencies
- **Consumes:** `narf-lib`, `narf-scheduler`, `narf-capabilities`.
- **Provides to:** `power/`, `drivers/`.
