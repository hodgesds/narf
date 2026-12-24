#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
#
# Regenerate drivers/gpio/src/intel_pinctrl_tables.rs from a Linux tree:
#   python3 drivers/gpio/gen_intel_pinctrl_tables.py \\
#       drivers/gpio/src/intel_pinctrl_tables.rs <linux>/drivers/pinctrl/intel
# then run cargo fmt.
import re, sys
base = sys.argv[2].rstrip('/') + '/' if len(sys.argv) > 2 else 'drivers/pinctrl/intel/'
files = ['sunrisepoint','cannonlake','icelake','jasperlake','tigerlake','alderlake','meteorlake','lakefield']
out_socs = []
hid_map = []
for f in files:
    src = open(base + 'pinctrl-%s.c' % f).read()
    defs = dict(re.findall(r'#define\s+(\w+)\s+(0x[0-9a-fA-F]+)\b', src))
    # community macro -> (kind, prefix, extra)
    cmacros = {}
    for m in re.finditer(r'#define\s+(\w+_COMMUNITY)\(([^)]*)\)\s*\\\s*\n\s*(INTEL_COMMUNITY_GPPS|INTEL_COMMUNITY_SIZE)\(([^)]*)\)', src):
        name, params, kind, args = m.groups()
        args = [a.strip() for a in args.split(',')]
        cmacros[name] = (kind, args)
    gpps = {}
    for m in re.finditer(r'static const struct intel_padgroup (\w+)\[\] = \{(.*?)\};', src, re.S):
        groups = []
        for g in re.finditer(r'\w*GPP\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([\w-]+)\s*\)', m.group(2)):
            r, s, e, gb = g.groups()
            r, s, e = int(r), int(s), int(e)
            if gb == 'INTEL_GPIO_BASE_NOMAP': gbv = -1
            elif gb == 'INTEL_GPIO_BASE_ZERO': gbv = 0
            elif gb == 'INTEL_GPIO_BASE_MATCH' or int(gb, 0) == 0: gbv = s  # MATCH == 0
            else: gbv = int(gb, 0)
            groups.append((r, s, e - s + 1, gbv))
        gpps[m.group(1)] = groups
    comms = {}
    for m in re.finditer(r'static const struct intel_community (\w+)\[\] = \{(.*?)\};', src, re.S):
        lst = []
        for c in re.finditer(r'(\w+_COMMUNITY)\(([^)]*)\)', m.group(2)):
            mac, args = c.groups()
            args = [a.strip() for a in args.split(',')]
            kind, margs = cmacros[mac]
            prefix = margs[-1]
            off = lambda k: int(defs['%s_%s' % (prefix, k)], 16)
            b, s, e = int(args[0]), int(args[1]), int(args[2])
            # padown_num as intel_pinctrl_add_padgroups_by_{gpps,size}.
            if kind == 'INTEL_COMMUNITY_GPPS':
                groups = []
                pn = 0
                for (r, gs_, size, gbv) in gpps[args[3]]:
                    groups.append((r, gs_, size, gbv, pn))
                    pn += (size * 4 + 31) // 32
            else:
                gs = int(margs[3]); gn = int(margs[4])
                groups = []
                i = 0; p = s; pn = 0
                while p <= e:
                    size = min(gs, e - p + 1)
                    groups.append((i, p, size, p, pn)); i += 1; p += size; pn += gn
            lst.append(dict(barno=b, pin_base=s, npins=e - s + 1, padown=off('PAD_OWN'), hostown=off('HOSTSW_OWN'), is_=off('GPI_IS'), ie=off('GPI_IE'), groups=groups))
        comms[m.group(1)] = lst
    socs = {}
    for m in re.finditer(r'static const struct intel_pinctrl_soc_data (\w+) = \{(.*?)\};', src, re.S):
        cm = re.search(r'\.communities\s*=\s*(\w+)', m.group(2))
        socs[m.group(1)] = cm.group(1)
    for m in re.finditer(r'\{\s*"(\w+)",\s*\(kernel_ulong_t\)&?(\w+)\s*\}', src):
        hid, soc = m.groups()
        if soc in socs:
            hid_map.append((hid, soc))
    for soc, cname in socs.items():
        out_socs.append((soc, f, comms[cname]))

o = []
o.append('// SPDX-License-Identifier: GPL-2.0-or-later\n// SPDX-FileCopyrightText: NARF contributors\n// Linux kernel credits: see LICENSES.md.\n')
o.append('''//! Intel PCH pin community tables, generated from Linux
//! `drivers/pinctrl/intel/pinctrl-*.c` (sunrisepoint, cannonlake,
//! icelake, jasperlake, tigerlake, alderlake, meteorlake, lakefield) by
//! `drivers/gpio/gen_intel_pinctrl_tables.py`: each community's pin
//! range, its pad-ownership, host-ownership and interrupt register
//! offsets, and its pad groups with their ACPI GPIO numbers.
//!
//! A pad group's `gpio_base` is the first ACPI GPIO number (the number a
//! `GpioInt` / `GpioIo` resource names) of the group; `None` is Linux
//! `INTEL_GPIO_BASE_NOMAP` (no GPIO numbers). `INTEL_GPIO_BASE_MATCH` is
//! already resolved to the group's first pin, and Sunrisepoint-LP's
//! fixed-size groups (`INTEL_COMMUNITY_SIZE`, 24 pads) are expanded the
//! way `intel_pinctrl_add_padgroups_by_size` does, `padown_num`
//! included.
''')
o.append('use crate::intel_pinctrl::{IntelCommunityDesc, IntelPadGroup, IntelSocDesc};\n')
def g(x):
    r,s,size,gb,pn = x
    return 'IntelPadGroup { reg_num: %d, base: %d, size: %d, gpio_base: %s, padown_num: %d }' % (r, s, size, 'None' if gb < 0 else 'Some(%d)' % gb, pn)
for soc, f, cl in out_socs:
    o.append('/// `%s` (pinctrl-%s.c).' % (soc, f))
    o.append('pub static %s: IntelSocDesc = IntelSocDesc {\n    name: "%s",\n    communities: &[' % (soc.upper(), soc.replace('_soc_data','')))
    for c in cl:
        o.append('        IntelCommunityDesc {\n            barno: %d,\n            pin_base: %d,\n            npins: %d,\n            padown_offset: %#x,\n            hostown_offset: %#x,\n            is_offset: %#x,\n            ie_offset: %#x,\n            groups: &[' % (c['barno'], c['pin_base'], c['npins'], c['padown'], c['hostown'], c['is_'], c['ie']))
        for x in c['groups']:
            o.append('                %s,' % g(x))
        o.append('            ],\n        },')
    o.append('    ],\n};\n')
o.append('/// ACPI `_HID` to SoC table, as Linux\'s `acpi_device_id` lists.')
o.append('pub static BY_HID: &[(&str, &IntelSocDesc)] = &[')
for hid, soc in hid_map:
    o.append('    ("%s", &%s),' % (hid, soc.upper()))
o.append('];')
open(sys.argv[1], 'w').write('\n'.join(o) + '\n')
print(len(out_socs), 'socs', len(hid_map), 'hids')
