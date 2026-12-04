// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.

// Frozen reference data; source provenance is recorded in this file and rtw89/REFERENCE_FIXTURES.md.
// Frozen Linux rtw89 command-descriptor reference bytes.
const GOLDEN:&[Case]=&[
Case{chip:ChipId::Rtl8852A,kind:Kind::Header,length:1,descriptor:&[0,0,12,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852A,kind:Kind::Header,length:72,descriptor:&[0,0,12,0,0,0,0,0,72,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852A,kind:Kind::Header,length:2020,descriptor:&[0,0,12,0,0,0,0,0,228,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852A,kind:Kind::Section,length:1,descriptor:&[0,0,28,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852A,kind:Kind::Section,length:72,descriptor:&[0,0,28,0,0,0,0,0,72,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852A,kind:Kind::Section,length:2020,descriptor:&[0,0,28,0,0,0,0,0,228,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852B,kind:Kind::Header,length:1,descriptor:&[0,0,12,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852B,kind:Kind::Header,length:72,descriptor:&[0,0,12,0,0,0,0,0,72,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852B,kind:Kind::Header,length:2020,descriptor:&[0,0,12,0,0,0,0,0,228,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852B,kind:Kind::Section,length:1,descriptor:&[0,0,28,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852B,kind:Kind::Section,length:72,descriptor:&[0,0,28,0,0,0,0,0,72,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852B,kind:Kind::Section,length:2020,descriptor:&[0,0,28,0,0,0,0,0,228,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852C,kind:Kind::Header,length:1,descriptor:&[1,0,0,13,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852C,kind:Kind::Header,length:72,descriptor:&[72,0,0,13,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852C,kind:Kind::Header,length:2020,descriptor:&[228,7,0,13,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852C,kind:Kind::Section,length:1,descriptor:&[1,0,0,14,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852C,kind:Kind::Section,length:72,descriptor:&[72,0,0,14,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8852C,kind:Kind::Section,length:2020,descriptor:&[228,7,0,14,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8851B,kind:Kind::Header,length:1,descriptor:&[0,0,12,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8851B,kind:Kind::Header,length:72,descriptor:&[0,0,12,0,0,0,0,0,72,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8851B,kind:Kind::Header,length:2020,descriptor:&[0,0,12,0,0,0,0,0,228,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8851B,kind:Kind::Section,length:1,descriptor:&[0,0,28,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8851B,kind:Kind::Section,length:72,descriptor:&[0,0,28,0,0,0,0,0,72,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
Case{chip:ChipId::Rtl8851B,kind:Kind::Section,length:2020,descriptor:&[0,0,28,0,0,0,0,0,228,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},
];
