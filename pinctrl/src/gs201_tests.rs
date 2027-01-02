//! Fixture tests for the GS201 pinctrl/GPIO/EINT model.
//!
//! The fixture DT mirrors the stock panther tree's shape (alive +
//! far-alive + peric0 controllers, `key-*` pinmux states, merged
//! `gpio-keys` volume buttons) at reduced size; register fixtures
//! are plain arrays behind the `Mmio` trait. No silicon involved.

#![cfg(any(test, feature = "kernel-test"))]

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::gs201::{
    apply_consumer_state, apply_state_set, audit_controller_states, audit_pin_states, bank_by_name,
    controller_by_base, parse_controllers, parse_gpio_keys, parse_pin_ref, parse_pinctrl_consumers,
    resolve_state_set, set_wakeup_mask, wakeup_eint_count, wakeup_eint_index, wakeup_mask_location,
    Controller, DtController, EintKind, Error, Mmio, PinAuditError, PinConflictField, PinRef,
    PinState, StateApplyError, Trigger, CONTROLLERS, FUNC_EINT, FUNC_INPUT, FUNC_OUTPUT, PUD_DOWN,
    PUD_NONE, PUD_UP,
};

// ── fixture MMIO ──────────────────────────────────────────────────

#[derive(Debug)]
struct Fixture {
    // Covers both windows the fixture is used for: controller
    // registers (EINT pend at 0xa00 + per-bank offset) and the PMU
    // wakeup-mask registers at 0x3a80/0x3a84/0x3a88
    // (`WAKEUP_MASK_OFFSETS`), which index up to 0xea2.
    regs: [u32; 0x1000],
}

impl Fixture {
    fn new() -> Self {
        Self { regs: [0; 0x1000] }
    }
}

impl Mmio for Fixture {
    fn read32(&self, offset: u32) -> u32 {
        self.regs[(offset / 4) as usize]
    }
    fn write32(&mut self, offset: u32, value: u32) {
        self.regs[(offset / 4) as usize] = value;
    }
}

// ── minimal FDT builder (nested nodes) ────────────────────────────

struct Node {
    name: &'static str,
    props: Vec<(&'static str, Vec<u8>)>,
    children: Vec<Node>,
}

fn cells(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|c| c.to_be_bytes()).collect()
}

fn strings(v: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in v {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    out
}

fn build_fdt(root: &Node) -> Vec<u8> {
    let mut strtab: Vec<u8> = Vec::new();
    let mut intern = |strtab: &mut Vec<u8>, name: &str| -> u32 {
        let mut i = 0;
        while i + name.len() < strtab.len() {
            if &strtab[i..i + name.len()] == name.as_bytes() && strtab[i + name.len()] == 0 {
                return i as u32;
            }
            i += 1;
        }
        let off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        off
    };
    fn emit(
        node: &Node,
        s: &mut Vec<u8>,
        strtab: &mut Vec<u8>,
        intern: &mut dyn FnMut(&mut Vec<u8>, &str) -> u32,
    ) {
        s.extend_from_slice(&1u32.to_be_bytes()); // BEGIN_NODE
        s.extend_from_slice(node.name.as_bytes());
        s.push(0);
        while s.len() % 4 != 0 {
            s.push(0);
        }
        for (name, val) in &node.props {
            let off = intern(strtab, name);
            s.extend_from_slice(&3u32.to_be_bytes()); // PROP
            s.extend_from_slice(&(val.len() as u32).to_be_bytes());
            s.extend_from_slice(&off.to_be_bytes());
            s.extend_from_slice(val);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        for child in &node.children {
            emit(child, s, strtab, intern);
        }
        s.extend_from_slice(&2u32.to_be_bytes()); // END_NODE
    }
    let mut s: Vec<u8> = Vec::new();
    emit(root, &mut s, &mut strtab, &mut intern);
    s.extend_from_slice(&9u32.to_be_bytes()); // END
    let off_rsv = 40u32;
    let rsv_len = 16u32;
    let off_struct = off_rsv + rsv_len;
    let off_strings = off_struct + s.len() as u32;
    let total = off_strings + strtab.len() as u32;
    let mut out = Vec::new();
    for v in [
        0xd00d_feed,
        total,
        off_struct,
        off_strings,
        off_rsv,
        17,
        16,
        0,
        strtab.len() as u32,
        s.len() as u32,
    ] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&s);
    out.extend_from_slice(&strtab);
    out
}

fn bank_node(name: &'static str, phandle: u32, nr_irqs: u32, first_irq: u32) -> Node {
    let mut irqs = Vec::new();
    for i in 0..nr_irqs {
        irqs.extend_from_slice(&[0, first_irq + i, 4]);
    }
    Node {
        name,
        props: alloc::vec![
            ("gpio-controller", Vec::new()),
            ("#gpio-cells", cells(&[2])),
            ("interrupt-controller", Vec::new()),
            ("#interrupt-cells", cells(&[3])),
            ("interrupts", cells(&irqs)),
            ("phandle", cells(&[phandle])),
        ],
        children: Vec::new(),
    }
}

fn state_node(name: &'static str, phandle: u32, pins: &[&str], function: u32, pud: u32) -> Node {
    Node {
        name,
        props: alloc::vec![
            ("samsung,pins", strings(pins)),
            ("samsung,pin-function", cells(&[function])),
            ("samsung,pin-pud", cells(&[pud])),
            ("samsung,pin-drv", cells(&[0])),
            ("phandle", cells(&[phandle])),
        ],
        children: Vec::new(),
    }
}

/// Fixture tree shaped like the merged panther DT: alive (gpa9,
/// gpa10 + key states + wakeup-eint), far-alive (gpa8 + key-volup),
/// peric0 (gpp1 + uart1-bus), gpio_keys with both volume buttons.
fn fixture_dt() -> Vec<u8> {
    let alive = Node {
        name: "pinctrl@180D0000",
        props: alloc::vec![
            ("compatible", strings(&["google,gs201-pinctrl"])),
            ("reg", cells(&[0, 0x180d_0000, 0x1000])),
            ("phandle", cells(&[100])),
        ],
        children: alloc::vec![
            bank_node("gpa9", 101, 8, 34),
            bank_node("gpa10", 102, 2, 42),
            state_node("key-voldown", 42, &["gpa10-1"], 15, 3),
            state_node("key-power", 44, &["gpa10-0"], 15, 3),
            Node {
                name: "wakeup-interrupt-controller",
                props: alloc::vec![("compatible", strings(&["samsung,exynos7-wakeup-eint"]),)],
                children: Vec::new(),
            },
        ],
    };
    let far = Node {
        name: "pinctrl@180E0000",
        props: alloc::vec![
            ("compatible", strings(&["google,gs201-pinctrl"])),
            ("reg", cells(&[0, 0x180e_0000, 0x1000])),
            ("phandle", cells(&[110])),
        ],
        children: alloc::vec![
            bank_node("gpa8", 111, 8, 56),
            state_node("key-volup", 43, &["gpa8-5"], 15, 0),
            Node {
                name: "wakeup-interrupt-controller",
                props: alloc::vec![("compatible", strings(&["samsung,exynos7-wakeup-eint"]),)],
                children: Vec::new(),
            },
        ],
    };
    let peric0 = Node {
        name: "pinctrl@10840000",
        props: alloc::vec![
            ("compatible", strings(&["google,gs201-pinctrl"])),
            ("reg", cells(&[0, 0x1084_0000, 0x1000])),
            ("interrupts", cells(&[0, 200, 4])),
            ("phandle", cells(&[120])),
        ],
        children: alloc::vec![
            bank_node("gpp1", 121, 0, 0),
            state_node("uart1-bus", 122, &["gpp1-0", "gpp1-1"], 2, 0),
        ],
    };
    let keys = Node {
        name: "gpio_keys",
        props: alloc::vec![
            ("compatible", strings(&["gpio-keys"])),
            ("pinctrl-names", strings(&["default"])),
            ("pinctrl-0", cells(&[42, 43, 44])),
            ("phandle", cells(&[130])),
        ],
        children: alloc::vec![
            Node {
                name: "button@1",
                props: alloc::vec![
                    ("label", strings(&["gpio-keys: KEY_VOLUMEDOWN"])),
                    ("linux,code", cells(&[114])),
                    ("gpios", cells(&[102, 1, 15])),
                    ("wakeup-source", Vec::new()),
                ],
                children: Vec::new(),
            },
            Node {
                name: "button@2",
                props: alloc::vec![
                    ("label", strings(&["gpio-keys: KEY_VOLUMEUP"])),
                    ("linux,code", cells(&[115])),
                    ("gpios", cells(&[111, 5, 15])),
                    ("wakeup-source", Vec::new()),
                ],
                children: Vec::new(),
            },
        ],
    };
    // A generic consumer with two named lists: default spans
    // the alive and far-alive controllers, sleep is the
    // peric0 UART state.
    let consumer = Node {
        name: "consumer@0",
        props: alloc::vec![
            ("compatible", strings(&["test,pinctrl-consumer"])),
            ("pinctrl-names", strings(&["default", "sleep"])),
            ("pinctrl-0", cells(&[42, 43])),
            ("pinctrl-1", cells(&[122])),
        ],
        children: Vec::new(),
    };
    build_fdt(&Node {
        name: "",
        props: alloc::vec![
            ("#address-cells", cells(&[2])),
            ("#size-cells", cells(&[1])),
        ],
        children: alloc::vec![alive, far, peric0, keys, consumer],
    })
}

// ── static table ──────────────────────────────────────────────────

fn smoke_gs201_table_shape() -> TestResult {
    if CONTROLLERS.len() != 9 {
        return TestResult::Fail("nine controllers");
    }
    // The five controllers named in #5678 must all be present.
    for base in [
        0x1084_0000,
        0x10c4_0000,
        0x1446_0000,
        0x180d_0000,
        0x180e_0000,
    ] {
        if controller_by_base(base).is_none() {
            return TestResult::Fail("named controller missing");
        }
    }
    if wakeup_eint_count() != 66 {
        return TestResult::Fail("66 wakeup eints");
    }
    // gpa2 is 4 pins on GS201 (DT), not GS101's 5.
    let (_, gpa2) = bank_by_name("gpa2").expect("gpa2");
    if gpa2.nr_pins != 4 || gpa2.eint != EintKind::Wakeup {
        return TestResult::Fail("gpa2 shape");
    }
    // Split HSI2 banks refuse EINT offsets.
    for name in ["gph2", "gph3", "gph4"] {
        let (_, b) = bank_by_name(name).expect("gph");
        if b.eint_offset.is_some() || b.eint != EintKind::UnknownOffset {
            return TestResult::Fail("gph eint must be unknown");
        }
    }
    // FLTCON packing: cumulative, second reg only above 4 pins.
    let alive = controller_by_base(0x180d_0000).expect("alive");
    let mut expect = 0u32;
    for b in alive.banks {
        if b.fltcon_offset != Some(expect) {
            return TestResult::Fail("fltcon packing");
        }
        expect += b.fltcon_regs() * 4;
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_table_shape);

fn smoke_gs201_wakeup_numbering() -> TestResult {
    // Panther overlay buttons: voldown gpa10-1, volup gpa8-5,
    // power pinmux gpa10-0.
    if wakeup_eint_index("gpa10", 1) != Some(43)
        || wakeup_eint_index("gpa8", 5) != Some(61)
        || wakeup_eint_index("gpa10", 0) != Some(42)
        || wakeup_eint_index("gpa0", 0) != Some(0)
        || wakeup_eint_index("gpa11", 1) != Some(65)
    {
        return TestResult::Fail("wakeup numbering");
    }
    if wakeup_eint_index("gpp0", 0).is_some() || wakeup_eint_index("gpa10", 2).is_some() {
        return TestResult::Fail("non-wakeup/out-of-range must be None");
    }
    if wakeup_mask_location(43) != Ok((0x3a84, 11))
        || wakeup_mask_location(61) != Ok((0x3a84, 29))
        || wakeup_mask_location(0) != Ok((0x3a80, 0))
        || wakeup_mask_location(65) != Ok((0x3a88, 1))
        || wakeup_mask_location(66).is_ok()
    {
        return TestResult::Fail("wakeup mask location");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_wakeup_numbering);

fn smoke_gs201_wakeup_mask_polarity() -> TestResult {
    let mut pmu = Fixture::new();
    pmu.write32(0x3a84, 0xffff_ffff);
    // Enabling wake clears the mask bit; disabling sets it again.
    if set_wakeup_mask(&mut pmu, 43, true).is_err() {
        return TestResult::Fail("set wakeup mask");
    }
    if pmu.read32(0x3a84) != !(1 << 11) {
        return TestResult::Fail("wake enable clears bit");
    }
    if set_wakeup_mask(&mut pmu, 43, false).is_err() || pmu.read32(0x3a84) != 0xffff_ffff {
        return TestResult::Fail("wake disable sets bit");
    }
    if set_wakeup_mask(&mut pmu, 66, true).is_err() {
        // expected
    } else {
        return TestResult::Fail("eint 66 must be refused");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_wakeup_mask_polarity);

// ── register model ────────────────────────────────────────────────

fn smoke_gs201_gpio_direction_and_dat() -> TestResult {
    let desc = controller_by_base(0x1084_0000).expect("peric0");
    let mut fx = Fixture::new();
    let mut ctrl = Controller::new(desc, &mut fx);
    // gpp1 is bank index 1: CON at 0x20, DAT at 0x24.
    if ctrl.gpio_direction("gpp1", 2, true, true).is_err() {
        return TestResult::Fail("direction output");
    }
    if ctrl.function("gpp1", 2) != Ok(FUNC_OUTPUT) || ctrl.gpio_read("gpp1", 2) != Ok(true) {
        return TestResult::Fail("output high");
    }
    if ctrl.gpio_write("gpp1", 2, false).is_err() || ctrl.gpio_read("gpp1", 2) != Ok(false) {
        return TestResult::Fail("drive low");
    }
    if ctrl.gpio_direction("gpp1", 2, false, false).is_err()
        || ctrl.function("gpp1", 2) != Ok(FUNC_INPUT)
    {
        return TestResult::Fail("direction input");
    }
    // DAT write while input is refused; bad pin/bank refused.
    if ctrl.gpio_write("gpp1", 2, true) != Err(Error::Unsupported)
        || ctrl.gpio_read("gpp1", 4) != Err(Error::InvalidPin)
        || ctrl.gpio_read("gpa0", 0) != Err(Error::UnknownBank)
    {
        return TestResult::Fail("refusals");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_gpio_direction_and_dat);

fn smoke_gs201_pull_and_drive_fields() -> TestResult {
    let desc = controller_by_base(0x180e_0000).expect("far-alive");
    let mut fx = Fixture::new();
    let mut ctrl = Controller::new(desc, &mut fx);
    // gpa8: bank index 2, PUD at 0x48, DRV at 0x4c; pin 5 field
    // shift 20.
    if ctrl.set_pull("gpa8", 5, PUD_UP).is_err() || ctrl.set_drive("gpa8", 5, 2).is_err() {
        return TestResult::Fail("pull/drive set");
    }
    let _ = ctrl;
    if fx.read32(0x48) != PUD_UP << 20 || fx.read32(0x4c) != 2 << 20 {
        return TestResult::Fail("pull/drive fields");
    }
    let mut ctrl = Controller::new(desc, &mut fx);
    if ctrl.set_pull("gpa8", 5, 2) != Err(Error::InvalidValue)
        || ctrl.set_pull("gpa8", 5, PUD_DOWN).is_err()
        || ctrl.set_pull("gpa8", 5, PUD_NONE).is_err()
    {
        return TestResult::Fail("pud encodings");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_pull_and_drive_fields);

fn smoke_gs201_eint_configure_mask_ack() -> TestResult {
    let desc = controller_by_base(0x180d_0000).expect("alive");
    let mut fx = Fixture::new();
    // Pre-set another pin's pending bit: ack must not clear it.
    fx.write32(0xa00 + 0x1c, 1 << 0);
    let mut ctrl = Controller::new(desc, &mut fx);
    // gpa10: eint_offset 0x1c. Configure pin 1 (volume-down).
    if ctrl.eint_configure("gpa10", 1, Trigger::EdgeBoth).is_err() {
        return TestResult::Fail("eint configure");
    }
    if ctrl.function("gpa10", 1) != Ok(FUNC_EINT) {
        return TestResult::Fail("con = eint");
    }
    let _ = ctrl;
    // ECON field pin1 = 4 (both edges) at shift 4; EMASK bit1 set.
    if fx.read32(0x700 + 0x1c) != 4 << 4 || fx.read32(0x900 + 0x1c) != 1 << 1 {
        return TestResult::Fail("econ/emask");
    }
    let mut ctrl = Controller::new(desc, &mut fx);
    if ctrl.eint_unmask("gpa10", 1).is_err() || ctrl.eint_pending("gpa10", 1) != Ok(false) {
        return TestResult::Fail("unmask/pending");
    }
    let _ = ctrl;
    fx.write32(0xa00 + 0x1c, 0b11);
    let mut ctrl = Controller::new(desc, &mut fx);
    if ctrl.eint_pending_mask("gpa10") != Ok(0b11) || ctrl.eint_ack("gpa10", 1).is_err() {
        return TestResult::Fail("pending mask/ack");
    }
    let _ = ctrl;
    // Ack writes only bit1 (write-1-to-clear semantics).
    if fx.read32(0xa00 + 0x1c) != 1 << 1 {
        return TestResult::Fail("ack writes single bit");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_eint_configure_mask_ack);

fn smoke_gs201_eint_unknown_offset_refused() -> TestResult {
    let desc = controller_by_base(0x1446_0000).expect("hsi2b");
    let mut fx = Fixture::new();
    let mut ctrl = Controller::new(desc, &mut fx);
    if ctrl.eint_configure("gph3", 0, Trigger::EdgeFalling) != Err(Error::UnknownEintOffset)
        || ctrl.eint_pending_mask("gph3") != Err(Error::UnknownEintOffset)
    {
        return TestResult::Fail("unknown eint offset must refuse");
    }
    // GPIO/pinmux on the same bank still works (ufs-rst-n shape).
    if ctrl.set_function("gph3", 1, 2).is_err() || ctrl.function("gph3", 1) != Ok(2) {
        return TestResult::Fail("gph3 pinmux");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_eint_unknown_offset_refused);

// ── DT parsing ────────────────────────────────────────────────────

fn smoke_gs201_parse_controllers() -> TestResult {
    let blob = fixture_dt();
    let ctrls = parse_controllers(&blob);
    if ctrls.len() != 3 {
        return TestResult::Fail("three controllers parsed");
    }
    let alive = &ctrls[0];
    if alive.base != 0x180d_0000 || !alive.wakeup_eint || alive.banks.len() != 2 {
        return TestResult::Fail("alive shape");
    }
    // Per-pin interrupts = DT-verified pin count on alive banks.
    if alive.banks[0].name != "gpa9"
        || alive.banks[0].nr_interrupts != 8
        || alive.banks[1].nr_interrupts != 2
        || alive.banks[1].desc.map(|d| d.nr_pins) != Some(2)
    {
        return TestResult::Fail("alive banks");
    }
    if alive.states.len() != 2 || alive.states[0].name != "key-voldown" {
        return TestResult::Fail("alive states");
    }
    let st = &alive.states[0];
    if st.function != Some(15)
        || st.pud != Some(PUD_UP)
        || st.pins.len() != 1
        || st.pins[0].bank != "gpa10"
        || st.pins[0].pin != 1
    {
        return TestResult::Fail("key-voldown state");
    }
    let peric0 = &ctrls[2];
    if peric0.wakeup_eint || peric0.nr_interrupts != 1 || peric0.states.len() != 1 {
        return TestResult::Fail("peric0 shape");
    }
    if parse_pin_ref("gpp18-3").map(|p| (p.bank, p.pin)) != Some((String::from("gpp18"), 3))
        || parse_pin_ref("bogus").is_some()
    {
        return TestResult::Fail("pin ref parse");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_parse_controllers);

fn smoke_gs201_apply_dt_state() -> TestResult {
    let blob = fixture_dt();
    let ctrls = parse_controllers(&blob);
    let alive = &ctrls[0];
    let desc = alive.desc.expect("alive desc");
    let mut fx = Fixture::new();
    let mut ctrl = Controller::new(desc, &mut fx);
    // key-voldown: gpa10-1 function 15, pull-up.
    if ctrl.apply_state(&alive.states[0]).is_err() {
        return TestResult::Fail("apply key-voldown");
    }
    if ctrl.function("gpa10", 1) != Ok(FUNC_EINT) {
        return TestResult::Fail("applied function");
    }
    let _ = ctrl;
    // gpa10 CON at 0xe0 (bank 7), PUD at 0xe8; pin1 shift 4.
    if fx.read32(0xe0) != 15 << 4 || fx.read32(0xe8) != PUD_UP << 4 {
        return TestResult::Fail("applied registers");
    }
    // A state for another controller's pins is refused whole.
    let far_state = &ctrls[1].states[0];
    let mut ctrl = Controller::new(desc, &mut fx);
    if ctrl.apply_state(far_state) != Err(Error::UnresolvedPin) {
        return TestResult::Fail("cross-controller state refused");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_apply_dt_state);

fn smoke_gs201_gpio_keys_consumer() -> TestResult {
    let blob = fixture_dt();
    let ctrls = parse_controllers(&blob);
    let keys = match parse_gpio_keys(&blob) {
        Some(k) => k,
        None => return TestResult::Fail("gpio-keys parsed"),
    };
    if keys.keys.len() != 2 || keys.pinctrl_names != [String::from("default")] {
        return TestResult::Fail("keys shape");
    }
    let (down, up) = (&keys.keys[0], &keys.keys[1]);
    if down.code != Some(114) || up.code != Some(115) || !down.wakeup_source || !up.wakeup_source {
        return TestResult::Fail("key codes/wakeup");
    }
    // Phandles resolve to the alive banks the overlay names.
    if keys.resolve(down, &ctrls) != Some((0x180d_0000, "gpa10"))
        || keys.resolve(up, &ctrls) != Some((0x180e_0000, "gpa8"))
        || down.pin != 1
        || up.pin != 5
    {
        return TestResult::Fail("key gpio resolve");
    }
    // pinctrl-0 resolves to key-voldown/key-volup/key-power.
    let states = keys.resolve_states(&ctrls);
    if states.len() != 3
        || states[0].name != "key-voldown"
        || states[1].name != "key-volup"
        || states[2].name != "key-power"
    {
        return TestResult::Fail("key states resolve");
    }
    // Wakeup indices for the two buttons (PMU mask programming).
    if wakeup_eint_index("gpa10", down.pin as u8) != Some(43)
        || wakeup_eint_index("gpa8", up.pin as u8) != Some(61)
    {
        return TestResult::Fail("key wakeup indices");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_gpio_keys_consumer);

fn audit_state(name: &str, bank: &str, pin: u8) -> PinState {
    PinState {
        name: String::from(name),
        phandle: None,
        pins: alloc::vec![PinRef {
            bank: String::from(bank),
            pin,
        }],
        function: None,
        pud: None,
        drv: None,
        value: None,
        con_pdn: None,
        pud_pdn: None,
        malformed: Vec::new(),
    }
}

fn smoke_gs201_pinmux_conflict_audit() -> TestResult {
    // Identical re-claim and absent-vs-set fields are sharing,
    // not conflicts; disjoint pins never conflict.
    let mut a = audit_state("key-volup", "gpa8", 5);
    a.function = Some(FUNC_EINT);
    a.pud = Some(PUD_UP);
    let mut b = audit_state("key-default", "gpa8", 5);
    b.function = Some(FUNC_EINT);
    let mut c = audit_state("key-voldown", "gpa10", 1);
    c.function = Some(FUNC_INPUT);
    c.pud = Some(PUD_DOWN);
    if audit_pin_states(&[a.clone(), b.clone(), c.clone()]).is_err() {
        return TestResult::Fail("shared/disjoint states refused");
    }
    // Differing pull on the same pin refuses, naming both states.
    b.pud = Some(PUD_DOWN);
    match audit_pin_states(&[a.clone(), b]) {
        Err(PinAuditError::Conflict(conflict))
            if conflict.bank == "gpa8"
                && conflict.pin == 5
                && conflict.field == PinConflictField::Pull
                && conflict.first_state == "key-volup"
                && conflict.second_state == "key-default"
                && conflict.first_value == PUD_UP
                && conflict.second_value == PUD_DOWN => {}
        _ => return TestResult::Fail("pull conflict not refused exactly"),
    }
    // Differing function/drive/value each refuse too.
    for (field, mutate) in [
        (PinConflictField::Function, 0u8),
        (PinConflictField::Drive, 1),
        (PinConflictField::Value, 2),
    ] {
        let mut x = audit_state("x", "gpa8", 5);
        let mut y = audit_state("y", "gpa8", 5);
        match mutate {
            0 => {
                x.function = Some(FUNC_INPUT);
                y.function = Some(FUNC_OUTPUT);
            }
            1 => {
                x.drv = Some(1);
                y.drv = Some(2);
            }
            _ => {
                x.value = Some(0);
                y.value = Some(1);
            }
        }
        match audit_pin_states(&[x, y]) {
            Err(PinAuditError::Conflict(conflict)) if conflict.field == field => {}
            _ => return TestResult::Fail("field conflict not refused"),
        }
    }
    // Unresolved bank and out-of-range pin refuse, not wave through.
    let bad_bank = audit_state("bad", "gpzz9", 0);
    if !matches!(
        audit_pin_states(&[bad_bank]),
        Err(PinAuditError::UnresolvedPin { .. })
    ) {
        return TestResult::Fail("unknown bank accepted");
    }
    let bad_pin = audit_state("bad", "gpa10", 2);
    if !matches!(
        audit_pin_states(&[bad_pin]),
        Err(PinAuditError::UnresolvedPin { .. })
    ) {
        return TestResult::Fail("out-of-range pin accepted");
    }
    // The fixture tree's own states audit clean as one set.
    let blob = fixture_dt();
    let ctrls = parse_controllers(&blob);
    if audit_controller_states(&ctrls).is_err() {
        return TestResult::Fail("fixture controller states refused");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_pinmux_conflict_audit);

fn smoke_gs201_consumer_state_apply() -> TestResult {
    let blob = fixture_dt();
    let ctrls = parse_controllers(&blob);
    let consumers = parse_pinctrl_consumers(&blob);
    if consumers.len() != 2
        || consumers[0].node != "/gpio_keys"
        || consumers[1].node != "/consumer@0"
        || consumers[1].names != [String::from("default"), String::from("sleep")]
        || consumers[1].select("default") != Ok(&[42, 43][..])
        || consumers[1].select("sleep") != Ok(&[122][..])
        || consumers[1].select("turbo")
            != Err(StateApplyError::UnknownStateName {
                name: String::from("turbo"),
            })
    {
        return TestResult::Fail("consumer parse/select");
    }
    // Default spans alive + far-alive; both windows written.
    let mut alive_fx = Fixture::new();
    let mut far_fx = Fixture::new();
    let mut peric_fx = Fixture::new();
    let applied = apply_consumer_state(
        &ctrls,
        &consumers[1],
        "default",
        &mut [
            (0x180d_0000, &mut alive_fx as &mut dyn Mmio),
            (0x180e_0000, &mut far_fx as &mut dyn Mmio),
            (0x1084_0000, &mut peric_fx as &mut dyn Mmio),
        ],
    );
    if applied != Ok(2)
        || alive_fx.read32(0xe0) != 15 << 4
        || alive_fx.read32(0xe8) != PUD_UP << 4
        || far_fx.read32(0x40) != 15 << 20
        || peric_fx.regs.iter().any(|&r| r != 0)
    {
        return TestResult::Fail("default set applied across controllers");
    }
    // Sleep is the peric0 UART state alone.
    let applied = apply_consumer_state(
        &ctrls,
        &consumers[1],
        "sleep",
        &mut [(0x1084_0000, &mut peric_fx as &mut dyn Mmio)],
    );
    if applied != Ok(1) || peric_fx.read32(0x20) != 2 | (2 << 4) {
        return TestResult::Fail("sleep set applied");
    }
    // The gpio-keys default list applies its three states.
    let mut alive_fx = Fixture::new();
    let mut far_fx = Fixture::new();
    let applied = apply_consumer_state(
        &ctrls,
        &consumers[0],
        "default",
        &mut [
            (0x180d_0000, &mut alive_fx as &mut dyn Mmio),
            (0x180e_0000, &mut far_fx as &mut dyn Mmio),
        ],
    );
    if applied != Ok(3) || alive_fx.read32(0xe0) != 15 | (15 << 4) {
        return TestResult::Fail("gpio-keys default applied");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_consumer_state_apply);

/// Apply a set against fresh fixtures for all three fixture
/// controllers; returns the error and whether every register
/// stayed untouched.
fn refused(ctrls: &[DtController], phandles: &[u32]) -> (Option<StateApplyError>, bool) {
    let mut alive_fx = Fixture::new();
    let mut far_fx = Fixture::new();
    let mut peric_fx = Fixture::new();
    let err = apply_state_set(
        ctrls,
        phandles,
        &mut [
            (0x180d_0000, &mut alive_fx as &mut dyn Mmio),
            (0x180e_0000, &mut far_fx as &mut dyn Mmio),
            (0x1084_0000, &mut peric_fx as &mut dyn Mmio),
        ],
    )
    .err();
    let untouched = [&alive_fx, &far_fx, &peric_fx]
        .iter()
        .all(|fx| fx.regs.iter().all(|&r| r == 0));
    (err, untouched)
}

fn smoke_gs201_state_set_refuses_whole() -> TestResult {
    let blob = fixture_dt();
    let ctrls = parse_controllers(&blob);
    // Resolution refusals: nothing written, including for the
    // resolvable first state of a partly bad set.
    for (phandles, want) in [
        (&[][..], StateApplyError::EmptySet),
        (&[999][..], StateApplyError::UnresolvedPhandle(999)),
        (&[0][..], StateApplyError::UnresolvedPhandle(0)),
        (&[42, 999][..], StateApplyError::UnresolvedPhandle(999)),
        (&[42, 42][..], StateApplyError::DuplicatePhandle(42)),
    ] {
        let (err, untouched) = refused(&ctrls, phandles);
        if err != Some(want) || !untouched {
            return TestResult::Fail("resolution refusal writes nothing");
        }
    }
    // Ambiguous phandle: two states claim 42.
    let mut dup = ctrls.clone();
    dup[1].states[0].phandle = Some(42);
    let (err, untouched) = refused(&dup, &[42]);
    if err != Some(StateApplyError::AmbiguousPhandle(42)) || !untouched {
        return TestResult::Fail("ambiguous phandle refused");
    }
    // Conflicting co-applied set: same pin, differing pull.
    let mut conflict = ctrls.clone();
    conflict[1].states[0].pins = alloc::vec![PinRef {
        bank: String::from("gpa10"),
        pin: 1,
    }];
    conflict[1].states[0].pud = Some(PUD_DOWN);
    let (err, untouched) = refused(&conflict, &[42, 43]);
    if !matches!(
        err,
        Some(StateApplyError::Audit(PinAuditError::Conflict(_)))
    ) || !untouched
    {
        return TestResult::Fail("conflicting set refused");
    }
    // Invalid field values, unknown pins, malformed states and
    // power-down config on an alive bank each refuse whole.
    let mut bad_fn = ctrls.clone();
    bad_fn[0].states[0].function = Some(16);
    let mut bad_pin = ctrls.clone();
    bad_pin[0].states[0].pins[0].pin = 2;
    let mut malformed = ctrls.clone();
    malformed[0].states[0]
        .malformed
        .push(String::from("samsung,pins entry \"bogus\""));
    let mut alive_pdn = ctrls.clone();
    alive_pdn[0].states[0].con_pdn = Some(1);
    for (case, want) in [
        (bad_fn, Error::InvalidValue),
        (bad_pin, Error::UnresolvedPin),
        (malformed, Error::UnresolvedPin),
        (alive_pdn, Error::Unsupported),
    ] {
        let (err, untouched) = refused(&case, &[42, 43]);
        let ok = matches!(
            err,
            Some(StateApplyError::InvalidState { error, .. }) if error == want
        ) || matches!(err, Some(StateApplyError::Audit(_)));
        if !ok || !untouched {
            return TestResult::Fail("invalid state refused whole");
        }
    }
    // Unknown controller geometry refuses.
    let mut unknown = ctrls.clone();
    unknown[0].desc = None;
    let (err, untouched) = refused(&unknown, &[42]);
    if err != Some(StateApplyError::UnknownController { base: 0x180d_0000 }) || !untouched {
        return TestResult::Fail("unknown controller refused");
    }
    // Missing and duplicated windows refuse before any write.
    let mut alive_fx = Fixture::new();
    let err = apply_state_set(
        &ctrls,
        &[42, 43],
        &mut [(0x180d_0000, &mut alive_fx as &mut dyn Mmio)],
    );
    if err != Err(StateApplyError::MissingWindow { base: 0x180e_0000 })
        || alive_fx.regs.iter().any(|&r| r != 0)
    {
        return TestResult::Fail("missing window refused whole");
    }
    let mut far_fx = Fixture::new();
    let err = apply_state_set(
        &ctrls,
        &[42],
        &mut [
            (0x180d_0000, &mut alive_fx as &mut dyn Mmio),
            (0x180d_0000, &mut far_fx as &mut dyn Mmio),
        ],
    );
    if err != Err(StateApplyError::DuplicateWindow { base: 0x180d_0000 })
        || alive_fx.regs.iter().any(|&r| r != 0)
    {
        return TestResult::Fail("duplicate window refused whole");
    }
    // Resolution alone validates without windows.
    if resolve_state_set(&ctrls, &[42, 43]).map(|r| r.len()) != Ok(2) {
        return TestResult::Fail("resolve validates");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_state_set_refuses_whole);

fn smoke_gs201_malformed_dt_refused() -> TestResult {
    // A state with an unparseable pin entry and a two-cell
    // pin-pud records both defects and refuses audit/apply
    // instead of applying the parseable remainder.
    let blob = build_fdt(&Node {
        name: "",
        props: alloc::vec![
            ("#address-cells", cells(&[2])),
            ("#size-cells", cells(&[1])),
        ],
        children: alloc::vec![Node {
            name: "pinctrl@180D0000",
            props: alloc::vec![
                ("compatible", strings(&["google,gs201-pinctrl"])),
                ("reg", cells(&[0, 0x180d_0000, 0x1000])),
            ],
            children: alloc::vec![
                bank_node("gpa10", 102, 2, 42),
                Node {
                    name: "bad-state",
                    props: alloc::vec![
                        ("samsung,pins", strings(&["gpa10-1", "bogus"])),
                        ("samsung,pin-function", cells(&[15])),
                        ("samsung,pin-pud", cells(&[3, 3])),
                        ("phandle", cells(&[42])),
                    ],
                    children: Vec::new(),
                },
            ],
        }],
    });
    let ctrls = parse_controllers(&blob);
    if ctrls.len() != 1 || ctrls[0].states[0].malformed.len() != 2 {
        return TestResult::Fail("malformed state recorded");
    }
    if !matches!(
        audit_pin_states(&ctrls[0].states),
        Err(PinAuditError::MalformedState { .. })
    ) {
        return TestResult::Fail("malformed state audit refused");
    }
    let (err, untouched) = refused(&ctrls, &[42]);
    if !matches!(err, Some(StateApplyError::Audit(_))) || !untouched {
        return TestResult::Fail("malformed state apply refused");
    }
    // Consumer defects: a name with no list, a duplicated
    // name, and a non-phandle-list property.
    let blob = build_fdt(&Node {
        name: "",
        props: Vec::new(),
        children: alloc::vec![
            Node {
                name: "a@0",
                props: alloc::vec![
                    ("pinctrl-names", strings(&["default", "sleep"])),
                    ("pinctrl-0", cells(&[42])),
                ],
                children: Vec::new(),
            },
            Node {
                name: "b@0",
                props: alloc::vec![
                    ("pinctrl-names", strings(&["default", "default"])),
                    ("pinctrl-0", cells(&[42])),
                    ("pinctrl-1", cells(&[43])),
                ],
                children: Vec::new(),
            },
            Node {
                name: "c@0",
                props: alloc::vec![
                    ("pinctrl-names", strings(&["default"])),
                    ("pinctrl-0", alloc::vec![0, 0, 42]),
                ],
                children: Vec::new(),
            },
        ],
    });
    let consumers = parse_pinctrl_consumers(&blob);
    if consumers.len() != 3
        || consumers[0].select("sleep") != Err(StateApplyError::MissingStateList { index: 1 })
        || consumers[1].select("default")
            != Err(StateApplyError::AmbiguousStateName {
                name: String::from("default"),
            })
        || !matches!(
            consumers[2].select("default"),
            Err(StateApplyError::MalformedConsumer { .. })
        )
    {
        return TestResult::Fail("consumer defects refused");
    }
    TestResult::Pass
}
kernel_test_in!("pinctrl/gs201", smoke_gs201_malformed_dt_refused);

#[cfg(test)]
mod host {
    use super::*;

    #[test]
    fn gs201_fixtures_pass() {
        for (name, run) in [
            ("table", smoke_gs201_table_shape as fn() -> TestResult),
            ("numbering", smoke_gs201_wakeup_numbering),
            ("mask", smoke_gs201_wakeup_mask_polarity),
            ("gpio", smoke_gs201_gpio_direction_and_dat),
            ("pull", smoke_gs201_pull_and_drive_fields),
            ("eint", smoke_gs201_eint_configure_mask_ack),
            ("unknown", smoke_gs201_eint_unknown_offset_refused),
            ("parse", smoke_gs201_parse_controllers),
            ("apply", smoke_gs201_apply_dt_state),
            ("keys", smoke_gs201_gpio_keys_consumer),
            ("audit", smoke_gs201_pinmux_conflict_audit),
            ("consumer-apply", smoke_gs201_consumer_state_apply),
            ("refuses-whole", smoke_gs201_state_set_refuses_whole),
            ("malformed", smoke_gs201_malformed_dt_refused),
        ] {
            assert_eq!(run(), TestResult::Pass, "{name}");
        }
    }
}
