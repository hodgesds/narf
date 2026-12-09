// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Dynamic debug fixtures, laid out from Linux 7.4-rc6
//! `lib/dynamic_debug.c` (`ddebug_proc_show`, `ddebug_exec_queries`,
//! `ddebug_dyndbg_boot_param_cb`) and `lib/parser.c::match_wildcard`.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

static F0: AtomicU8 = AtomicU8::new(0);
static F1: AtomicU8 = AtomicU8::new(0);
static F2: AtomicU8 = AtomicU8::new(0);
static F3: AtomicU8 = AtomicU8::new(0);

fn probe_one() -> &'static str {
    "probe_one"
}
fn probe_two() -> &'static str {
    "probe_two"
}
fn reset_link() -> &'static str {
    "reset_link"
}

/// Four sites in two modules, one of them in a class.
static SITES: [Callsite; 4] = [
    Callsite {
        module_path: "narf_kt_a::core",
        file: "drivers/kt/src/core.rs",
        line: 10,
        format: "probing %s\n",
        class: None,
        function: probe_one,
        flags: &F0,
    },
    Callsite {
        module_path: "narf_kt_a::core",
        file: "drivers/kt/src/core.rs",
        line: 42,
        format: "bound\tto \"%s\"\n",
        class: None,
        function: probe_two,
        flags: &F1,
    },
    Callsite {
        module_path: "narf_kt_b",
        file: "net/kt/src/link.rs",
        line: 7,
        format: "link reset\n",
        class: None,
        function: reset_link,
        flags: &F2,
    },
    Callsite {
        module_path: "narf_kt_b",
        file: "net/kt/src/link.rs",
        line: 9,
        format: "core state\n",
        class: Some("DRM_UT_CORE"),
        function: reset_link,
        flags: &F3,
    },
];

fn reset() {
    for site in &SITES {
        site.flags.store(0, Ordering::Relaxed);
    }
}

fn flags() -> [u8; 4] {
    [
        SITES[0].flags(),
        SITES[1].flags(),
        SITES[2].flags(),
        SITES[3].flags(),
    ]
}

/// `ddebug_describe_flags` and `ddebug_proc_show`'s lines.
fn smoke_dyndbg_control_lines() -> TestResult {
    reset();
    if describe_flags(0) != "_"
        || describe_flags(FLAG_PRINT | FLAG_LINENO) != "pl"
        || describe_flags(0x7f) != "pmfsltd"
    {
        return TestResult::Fail("describe_flags");
    }
    let mut out = String::new();
    control_line(&SITES[0], &mut out);
    control_line(&SITES[1], &mut out);
    control_line(&SITES[3], &mut out);
    let want = "drivers/kt/src/core.rs:10 [narf_kt_a]probe_one =_ \"probing %s\\n\"\n\
                drivers/kt/src/core.rs:42 [narf_kt_a]probe_two =_ \"bound\\tto \"%s\"\\n\"\n\
                net/kt/src/link.rs:9 [narf_kt_b]reset_link =_ \"core state\\n\" class:DRM_UT_CORE\n";
    if out != want {
        return TestResult::Fail("control lines");
    }
    if CONTROL_HEADER != "# filename:lineno [module]function flags format\n" {
        return TestResult::Fail("control header");
    }
    TestResult::Pass
}
kernel_test_in!("console/dynamic_debug", smoke_dyndbg_control_lines);

/// The match-specs and the `+ - =` operators.
fn smoke_dyndbg_queries_select_sites() -> TestResult {
    reset();
    // file by base name; `+p`.
    if exec_queries_on(&SITES, "file core.rs +p", None) != Ok(2) || flags() != [1, 1, 0, 0] {
        return TestResult::Fail("file +p");
    }
    // module and function wildcards; `=` replaces.
    if exec_queries_on(&SITES, "module narf_kt_? func *_two =pl", None) != Ok(1)
        || flags() != [1, FLAG_PRINT | FLAG_LINENO, 0, 0]
    {
        return TestResult::Fail("module/func =pl");
    }
    // line range and `-`.
    if exec_queries_on(&SITES, "file drivers/kt/src/core.rs line 40-50 -p", None) != Ok(1)
        || flags() != [1, FLAG_LINENO, 0, 0]
    {
        return TestResult::Fail("line range -p");
    }
    // `file <name>:<line>` and `file <name>:<func>` tails.
    if exec_queries_on(&SITES, "file core.rs:10 +f", None) != Ok(1)
        || exec_queries_on(&SITES, "file link.rs:reset_* +m", None) != Ok(1)
        || flags() != [1 | FLAG_FUNCNAME, FLAG_LINENO, FLAG_MODNAME, 0]
    {
        return TestResult::Fail("file tails");
    }
    // Anchored and unanchored format, with escapes.
    reset();
    if exec_queries_on(&SITES, "format ^probing +p", None) != Ok(1)
        || exec_queries_on(&SITES, "format 'to \"' +t", None) != Ok(1)
        || exec_queries_on(&SITES, "format reset\\n +s", None) != Ok(1)
        || exec_queries_on(&SITES, "format ^reset +p", None) != Ok(0)
        || flags() != [FLAG_PRINT, FLAG_TID, FLAG_SOURCENAME, 0]
    {
        return TestResult::Fail("format");
    }
    // A class-less query leaves the class's site alone; `class` picks it.
    reset();
    if exec_queries_on(&SITES, "+p", None) != Ok(3)
        || flags() != [1, 1, 1, 0]
        || exec_queries_on(&SITES, "class DRM_UT_CORE +p", None) != Ok(1)
        || flags() != [1, 1, 1, 1]
        || exec_queries_on(&SITES, "class DRM_UT_KMS +p", None) != Ok(0)
    {
        return TestResult::Fail("class");
    }
    // Several queries: each applies, a comment is skipped.
    reset();
    if exec_queries_on(
        &SITES,
        "# a comment\nfile core.rs +p ; module narf_kt_b +p",
        None,
    ) != Ok(3)
    {
        return TestResult::Fail("multiple queries");
    }
    reset();
    TestResult::Pass
}
kernel_test_in!("console/dynamic_debug", smoke_dyndbg_queries_select_sites);

/// What `ddebug_exec_query` rejects (`-EINVAL`), and that the queries
/// around a bad one still apply.
fn smoke_dyndbg_query_errors() -> TestResult {
    reset();
    let cases: [(&str, QueryError); 9] = [
        ("file core.rs", QueryError::Flags),
        ("file core.rs +x", QueryError::Flags),
        ("file core.rs p", QueryError::Flags),
        ("file core.rs file x.rs +p", QueryError::Query),
        ("file +p", QueryError::Query),
        ("bogus x +p", QueryError::Query),
        ("line 20-10 +p", QueryError::Query),
        ("format \"unclosed +p", QueryError::Tokenize),
        ("a b c d e f g h i +p", QueryError::Tokenize),
    ];
    for (query, want) in cases {
        if exec_queries_on(&SITES, query, None) != Err(want) {
            return TestResult::Fail("a bad query was not refused");
        }
    }
    if flags() != [0; 4] {
        return TestResult::Fail("a refused query changed flags");
    }
    if exec_queries_on(
        &SITES,
        "file core.rs +p; bogus +p; file link.rs line 7 +p",
        None,
    ) != Err(QueryError::Query)
        || flags() != [1, 1, 1, 0]
    {
        return TestResult::Fail("queries around a bad one");
    }
    reset();
    TestResult::Pass
}
kernel_test_in!("console/dynamic_debug", smoke_dyndbg_query_errors);

/// `dyndbg=` and `<module>.dyndbg[=]` on the command line, up to `--`.
fn smoke_dyndbg_boot_params() -> TestResult {
    reset();
    let cmdline = "quiet dyndbg=\"file core.rs line 10 +p\" narf_kt_b.dyndbg \
                   \"narf_kt_a.dyndbg=func probe_two +pf\" other.param=1 \
                   -- narf_kt_b.dyndbg=+m";
    if apply_boot_params_on(&SITES, cmdline) != 3 {
        return TestResult::Fail("boot params applied");
    }
    if flags() != [FLAG_PRINT, FLAG_PRINT | FLAG_FUNCNAME, FLAG_PRINT, 0] {
        return TestResult::Fail("boot param flags");
    }
    reset();
    TestResult::Pass
}
kernel_test_in!("console/dynamic_debug", smoke_dyndbg_boot_params);

/// `match_wildcard` and the function name of a nested item's type name.
fn smoke_dyndbg_wildcard_and_function_names() -> TestResult {
    let yes = [
        ("*", "anything"),
        ("a*c", "abbbc"),
        ("a?c", "abc"),
        ("*.rs", "core.rs"),
        ("a*b*c", "axxbyyc"),
        ("abc**", "abc"),
    ];
    let no = [
        ("a?c", "ac"),
        ("*.c", "core.rs"),
        ("abc", "abcd"),
        ("ab", "a"),
    ];
    if !yes.iter().all(|(p, s)| match_wildcard(p, s))
        || no.iter().any(|(p, s)| match_wildcard(p, s))
    {
        return TestResult::Fail("match_wildcard");
    }
    if function_from_type_name("narf_net::ethtool::set_features::__narf_dyndbg_fn::f")
        != "set_features"
        || function_from_type_name("k::m::run::{{closure}}::{{closure}}::__narf_dyndbg_fn::f")
            != "run"
    {
        return TestResult::Fail("function_from_type_name");
    }
    TestResult::Pass
}
kernel_test_in!(
    "console/dynamic_debug",
    smoke_dyndbg_wildcard_and_function_names
);

fn kt_dyndbg_site(n: u32) {
    crate::pr_debug!("kt dyndbg site {}", n);
}

/// A `pr_debug!` site is in the image's table from boot with its module,
/// file, function and format, off until a query turns it on.
fn smoke_dyndbg_macro_registers_site() -> TestResult {
    kt_dyndbg_site(0);
    let Some(site) = callsites()
        .iter()
        .find(|s| s.file.ends_with("dynamic_debug_tests.rs") && s.format == "kt dyndbg site {}\n")
    else {
        return TestResult::Fail("pr_debug! site not in narf.dyndbg");
    };
    if site.module() != "narf_console" || site.function_name() != "kt_dyndbg_site" || site.enabled()
    {
        return TestResult::Fail("site identity");
    }
    if exec_queries("file dynamic_debug_tests.rs func kt_dyndbg_site +p", None) != Ok(1)
        || !site.enabled()
    {
        return TestResult::Fail("query did not enable the site");
    }
    kt_dyndbg_site(1);
    let _ = exec_queries("file dynamic_debug_tests.rs func kt_dyndbg_site -p", None);
    let mut line = String::new();
    control_line(site, &mut line);
    if !control_text().contains(&line) {
        return TestResult::Fail("site missing from control text");
    }
    TestResult::Pass
}
kernel_test_in!("console/dynamic_debug", smoke_dyndbg_macro_registers_site);
