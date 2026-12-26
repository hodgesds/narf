// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `KEY_*` and `BTN_*` numbers of `include/uapi/linux/input-event-codes.h`
//! that the tables of single makers' keys use.

macro_rules! codes {
    ($($name:ident = $number:literal),* $(,)?) => {
        $(pub(super) const $name: u16 = $number;)*
    };
}

codes! {
    AGAIN = 129, ANGLE = 0x173, AUDIO = 0x188, AUX = 0x186, BACK = 158, BATTERY = 236,
    BLUE = 0x191, BLUETOOTH = 237, BRIGHTNESSDOWN = 224, BRIGHTNESSUP = 225, CALC = 140,
    CAMERA = 212, CANCEL = 223, CHANNEL = 0x16b, CHAT = 216, CLOSE = 206, COMPUTER = 157,
    CONFIG = 171, CYCLEWINDOWS = 154, DASHBOARD = 204, DISPLAY_OFF = 245, DOCUMENTS = 235,
    DVD = 0x185, EJECTCD = 161, EMAIL = 215, EMOJI_PICKER = 0x249, F13 = 183, F14 = 184,
    F15 = 185, F16 = 186, F17 = 187, F18 = 188, F20 = 190, F21 = 191, FAVORITES = 0x16c,
    FILE = 144, FN = 0x1d0, FN_1 = 0x1de, FN_2 = 0x1df, FN_ESC = 0x1d1, FN_F5 = 0x1d6,
    FORWARD = 159, GREEN = 0x18f,
    HOME = 102, INFO = 0x166, KBDILLUMDOWN = 229, KBDILLUMTOGGLE = 228, KBDILLUMUP = 230,
    KEYBOARD = 0x176, KPEQUAL = 117, KPLEFTPAREN = 179, KPRIGHTPAREN = 180, LANGUAGE = 0x170,
    LAST = 0x195, MACRO1 = 0x290, MEDIA = 226, MENU = 139, MESSENGER = 0x1ae, MICMUTE = 248,
    MODE = 0x175, MP3 = 0x187, NEXT = 0x197, NEXTSONG = 163, NOTIFICATION_CENTER = 0x1bc,
    OK = 0x160, PHONE = 169, PLAY = 207, PLAYER = 0x183, PLAYPAUSE = 164, PRESENTATION = 0x1a9,
    PREVIOUSSONG = 165, PRINT = 210, PROG1 = 148, PROG2 = 149, PROG3 = 202, PROG4 = 203,
    PVR = 0x16e, RADIO = 0x181, RECORD = 167, RED = 0x18e, REDO = 182, REFRESH = 173,
    RFKILL = 247, SAVE = 234, SCALE = 120, SCREEN = 0x177, SEARCH = 217,
    SELECTIVE_SCREENSHOT = 0x27a, SHUFFLE = 0x19a, SLEEP = 142, SOUND = 213, SPREADSHEET = 0x1a7,
    STOP = 128, SUBTITLE = 0x172, SWITCHVIDEOMODE = 227, SYSRQ = 99, TEXT = 0x184, TV = 0x179,
    TV2 = 0x17a, UNDO = 131, VIDEO = 0x189, WLAN = 238, WORDPROCESSOR = 0x1a5, WWW = 150,
    YELLOW = 0x190, ZOOM = 0x174, ZOOMIN = 0x1a2, ZOOMOUT = 0x1a3, ZOOMRESET = 0x1a4,
}

/// `BTN_1`, and the eight after it.
pub(super) const BTN_1: u16 = 0x101;
pub(super) const BTN_A: u16 = 0x130;
pub(super) const BTN_B: u16 = 0x131;
