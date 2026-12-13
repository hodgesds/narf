# clk — Clock Framework

`narf-clk` is NARF's clock framework (issue #1052): the
provider/consumer model Linux drivers program against, in the
shape the `pwm` crate established (trait + capability kind +
devicetree-phandle registry + `register_initcalls` force-link
hook).

A provider owns silicon or firmware that can state a rate and
gate a clock; it implements `ClockProvider` and registers under
its devicetree phandle. A consumer decodes its node's
`clocks`/`clock-names` properties (`parse_dt_clocks`), resolves
one entry by name or index into a `Clock` handle, holds it
prepared/enabled while its hardware block runs, and reads the
rate its dividers derive from. Prepare and enable are separately
refcounted, with the provider transitions running only on
0→1 / 1→0, as in Linux's common clock framework. A consumer
whose provider has not registered yet gets
`ClockError::Deferred` — Linux's `-EPROBE_DEFER` — a retryable
miss rather than a hard failure or an invented rate.

First providers are the devicetree fixed clocks:
`register_dt_fixed_clocks` registers every enabled `fixed-clock`
and `fixed-factor-clock` node under its phandle, reporting only
rates the tree states. The BCM2835 mailbox firmware-clock
provider seam lives with the mailbox driver in
`drivers/platform`; a CPRMAN register-level provider and an SCMI
clock backend plug in behind the same trait later. Until a
provider for the Raspberry Pi 4's clock controller registers,
Pi consumers defer and keep firmware-programmed settings — the
UART clock rate (48 vs 54 MHz) is not hardcoded anywhere.

- Spec: [`specification/spec.md`](./specification/spec.md)
