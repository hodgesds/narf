# regulator — Regulator Framework

`narf-regulator` is NARF's regulator framework (issue #1053): the
provider/consumer power-rail model Linux drivers program against,
sibling to the clock framework (`clk`) in shape — provider trait,
capability kind, devicetree-phandle registry, `register_initcalls`
force-link hook.

A provider owns a rail and registers under its devicetree phandle
and supply name. A consumer resolves the rail its node declares
(`resolve_dt_supply` turns `vmmc-supply = <&rail>` into a
`Regulator` handle), enables it refcounted while its hardware
block runs, and asks for voltages inside a window the board
constraints clip before the provider sees it. A declared supply
whose provider has not registered defers (`-EPROBE_DEFER`); an
undeclared supply is `NotFound` and firmware state stands.

First providers are `regulator-fixed` (always-on, boot-on, or
GPIO-switched through a callback), registered from the tree by
`register_dt_fixed_regulators`, and `PmicRegulator` over a
`RegBus` register-bus seam that I2C/SPMI PMIC drivers adapt (the
I2C adapter lives in `drivers/platform`). First consumers:
SDHCI `vmmc`/`vqmmc-supply`, GENET `phy-supply`, DWC2
`vbus-supply`, PWM backlight `power-supply`. An SCMI
voltage-domain provider (#1051) plugs in behind the same trait.

- Spec: [`specification/spec.md`](./specification/spec.md)
