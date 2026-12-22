// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The keys of HID usages (Linux `drivers/hid/hid-input.c`,
//! `hid_keyboard[]` and `hidinput_configure_usage`), as numbers from
//! `include/uapi/linux/input-event-codes.h`.

/// `KEY_RFKILL`.
pub const RFKILL: u16 = 247;
/// `KEY_CAMERA`.
pub const CAMERA: u16 = 212;
/// `KEY_CAMERA_FOCUS`.
pub const CAMERA_FOCUS: u16 = 0x210;
/// `KEY_MACRO1`, and how many follow it.
pub const MACRO1: u16 = 0x290;
pub const MACROS: u16 = 0x1e;
/// `BTN_TRIGGER_HAPPY`.
pub const TRIGGER_HAPPY: u16 = 0x2c0;

/// `KEY_UNKNOWN`: a usage the table has no key for.
const UNK: u8 = 240;

/// The keyboard page. 0 is no key at all.
#[rustfmt::skip]
pub const KEYBOARD: [u8; 256] = [
      0,  0,  0,  0, 30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38,
     50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44,  2,  3,
      4,  5,  6,  7,  8,  9, 10, 11, 28,  1, 14, 15, 57, 12, 13, 26,
     27, 43, 43, 39, 40, 41, 51, 52, 53, 58, 59, 60, 61, 62, 63, 64,
     65, 66, 67, 68, 87, 88, 99, 70,119,110,102,104,111,107,109,106,
    105,108,103, 69, 98, 55, 74, 78, 96, 79, 80, 81, 75, 76, 77, 71,
     72, 73, 82, 83, 86,127,116,117,183,184,185,186,187,188,189,190,
    191,192,193,194,134,138,130,132,128,129,131,137,133,135,136,113,
    115,114,UNK,UNK,UNK,121,UNK, 89, 93,124, 92, 94, 95,UNK,UNK,UNK,
    122,123, 90, 91, 85,UNK,UNK,UNK,UNK,UNK,UNK,UNK,111,UNK,UNK,UNK,
    UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,
    UNK,UNK,UNK,UNK,UNK,UNK,179,180,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,
    UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,
    UNK,UNK,UNK,UNK,UNK,UNK,UNK,UNK,111,UNK,UNK,UNK,UNK,UNK,UNK,UNK,
     29, 42, 56,125, 97, 54,100,126,164,166,165,163,161,115,114,113,
    150,158,159,128,136,177,178,176,142,152,173,140,UNK,UNK,UNK,UNK,
];

/// "SystemControl" and "SC - Display" of the generic desktop page.
pub fn system_control(id: u16) -> Option<u16> {
    Some(match id {
        0x81 => 116,   // KEY_POWER
        0x82 => 142,   // KEY_SLEEP
        0x83 => 143,   // KEY_WAKEUP
        0x84 => 0x1b6, // KEY_CONTEXT_MENU
        0x85 => 139,   // KEY_MENU
        0x86 => 148,   // KEY_PROG1
        0x87 => 138,   // KEY_HELP
        0x88 => 174,   // KEY_EXIT
        0x89 => 0x161, // KEY_SELECT
        0x8a => 106,   // KEY_RIGHT
        0x8b => 105,   // KEY_LEFT
        0x8c => 103,   // KEY_UP
        0x8d => 108,   // KEY_DOWN
        0x8e => 0x164, // KEY_POWER2
        0x8f => 0x198, // KEY_RESTART
        0x9b => 0x24f, // KEY_DO_NOT_DISTURB
        0xa9 => 248,   // KEY_MICMUTE
        0xaa => 0x24e, // KEY_ACCESSIBILITY
        0xb5 => 227,   // KEY_SWITCHVIDEOMODE
        _ => return None,
    })
}

/// The vendor pages of HP: keys of a Dutch layout, and the second one.
pub fn hp_vendor(second: bool, id: u16) -> Option<u16> {
    Some(match (second, id) {
        (false, 0x21) => 210, // KEY_PRINT
        (false, 0x70) => 211, // KEY_HP
        (false, 0x71) => 212, // KEY_CAMERA
        (false, 0x72) => 213, // KEY_SOUND
        (false, 0x73) => 214, // KEY_QUESTION
        (false, 0x80) => 215, // KEY_EMAIL
        (false, 0x81) => 216, // KEY_CHAT
        (false, 0x82) => 217, // KEY_SEARCH
        (false, 0x83) => 218, // KEY_CONNECT
        (false, 0x84) => 219, // KEY_FINANCE
        (false, 0x85) => 220, // KEY_SPORT
        (false, 0x86) => 221, // KEY_SHOP
        (true, 0x01) => 248,  // KEY_MICMUTE
        (true, 0x03) => 224,  // KEY_BRIGHTNESSDOWN
        (true, 0x04) => 225,  // KEY_BRIGHTNESSUP
        _ => return None,
    })
}

/// The telephony page.
pub fn telephony(id: u16) -> Option<u16> {
    match id {
        0x2f => Some(248), // KEY_MICMUTE
        // KEY_NUMERIC_0 to 9, STAR, POUND, A to D.
        0xb0..=0xbf => Some(0x200 + (id - 0xb0)),
        _ => None,
    }
}

/// The consumer page.
pub fn consumer(id: u16) -> Option<u16> {
    let index = CONSUMER
        .binary_search_by_key(&id, |(usage, _)| *usage)
        .ok()?;
    Some(CONSUMER[index].1)
}

/// In order of usage.
#[rustfmt::skip]
pub(super) const CONSUMER: &[(u16, u16)] = &[
    (0x030, 116),   // KEY_POWER
    (0x031, 0x198), // KEY_RESTART
    (0x032, 142),   // KEY_SLEEP
    (0x034, 142),   // KEY_SLEEP
    (0x035, 228),   // KEY_KBDILLUMTOGGLE
    (0x036, 0x100), // BTN_MISC
    (0x040, 139),   // KEY_MENU
    (0x041, 0x161), // KEY_SELECT
    (0x042, 103),   // KEY_UP
    (0x043, 108),   // KEY_DOWN
    (0x044, 105),   // KEY_LEFT
    (0x045, 106),   // KEY_RIGHT
    (0x046, 1),     // KEY_ESC
    (0x047, 78),    // KEY_KPPLUS
    (0x048, 74),    // KEY_KPMINUS
    (0x060, 0x166), // KEY_INFO
    (0x061, 0x172), // KEY_SUBTITLE
    (0x063, 0x17b), // KEY_VCR
    (0x065, 212),   // KEY_CAMERA
    (0x069, 0x18e), // KEY_RED
    (0x06a, 0x18f), // KEY_GREEN
    (0x06b, 0x191), // KEY_BLUE
    (0x06c, 0x190), // KEY_YELLOW
    (0x06d, 0x177), // KEY_ASPECT_RATIO
    (0x06f, 225),   // KEY_BRIGHTNESSUP
    (0x070, 224),   // KEY_BRIGHTNESSDOWN
    (0x072, 0x1af), // KEY_BRIGHTNESS_TOGGLE
    (0x073, 0x250), // KEY_BRIGHTNESS_MIN
    (0x074, 0x251), // KEY_BRIGHTNESS_MAX
    (0x075, 244),   // KEY_BRIGHTNESS_AUTO
    (0x076, 0x24b), // KEY_CAMERA_ACCESS_ENABLE
    (0x077, 0x24c), // KEY_CAMERA_ACCESS_DISABLE
    (0x078, 0x24d), // KEY_CAMERA_ACCESS_TOGGLE
    (0x079, 230),   // KEY_KBDILLUMUP
    (0x07a, 229),   // KEY_KBDILLUMDOWN
    (0x07c, 228),   // KEY_KBDILLUMTOGGLE
    (0x082, 241),   // KEY_VIDEO_NEXT
    (0x083, 0x195), // KEY_LAST
    (0x084, 28),    // KEY_ENTER
    (0x088, 0x178), // KEY_PC
    (0x089, 0x179), // KEY_TV
    (0x08a, 150),   // KEY_WWW
    (0x08b, 0x185), // KEY_DVD
    (0x08c, 169),   // KEY_PHONE
    (0x08d, 0x16a), // KEY_PROGRAM
    (0x08e, 0x1a0), // KEY_VIDEOPHONE
    (0x08f, 0x1a1), // KEY_GAMES
    (0x090, 0x18c), // KEY_MEMO
    (0x091, 0x17f), // KEY_CD
    (0x092, 0x17b), // KEY_VCR
    (0x093, 0x182), // KEY_TUNER
    (0x094, 174),   // KEY_EXIT
    (0x095, 138),   // KEY_HELP
    (0x096, 0x180), // KEY_TAPE
    (0x097, 0x17a), // KEY_TV2
    (0x098, 0x17d), // KEY_SAT
    (0x09a, 0x16e), // KEY_PVR
    (0x09c, 0x192), // KEY_CHANNELUP
    (0x09d, 0x193), // KEY_CHANNELDOWN
    (0x0a0, 0x17c), // KEY_VCR2
    (0x0b0, 207),   // KEY_PLAY
    (0x0b1, 119),   // KEY_PAUSE
    (0x0b2, 167),   // KEY_RECORD
    (0x0b3, 208),   // KEY_FASTFORWARD
    (0x0b4, 168),   // KEY_REWIND
    (0x0b5, 163),   // KEY_NEXTSONG
    (0x0b6, 165),   // KEY_PREVIOUSSONG
    (0x0b7, 166),   // KEY_STOPCD
    (0x0b8, 161),   // KEY_EJECTCD
    (0x0b9, 0x19a), // KEY_SHUFFLE
    (0x0bc, 0x1b7), // KEY_MEDIA_REPEAT
    (0x0bf, 0x199), // KEY_SLOW
    (0x0cd, 164),   // KEY_PLAYPAUSE
    (0x0cf, 0x246), // KEY_VOICECOMMAND
    (0x0d8, 0x24a), // KEY_DICTATE
    (0x0d9, 0x249), // KEY_EMOJI_PICKER
    (0x0e2, 113),   // KEY_MUTE
    (0x0e5, 209),   // KEY_BASSBOOST
    (0x0e9, 115),   // KEY_VOLUMEUP
    (0x0ea, 114),   // KEY_VOLUMEDOWN
    (0x0f5, 0x199), // KEY_SLOW
    (0x181, 0x240), // KEY_BUTTONCONFIG
    (0x182, 156),   // KEY_BOOKMARKS
    (0x183, 171),   // KEY_CONFIG
    (0x184, 0x1a5), // KEY_WORDPROCESSOR
    (0x185, 0x1a6), // KEY_EDITOR
    (0x186, 0x1a7), // KEY_SPREADSHEET
    (0x187, 0x1a8), // KEY_GRAPHICSEDITOR
    (0x188, 0x1a9), // KEY_PRESENTATION
    (0x189, 0x1aa), // KEY_DATABASE
    (0x18a, 155),   // KEY_MAIL
    (0x18b, 0x1ab), // KEY_NEWS
    (0x18c, 0x1ac), // KEY_VOICEMAIL
    (0x18d, 0x1ad), // KEY_ADDRESSBOOK
    (0x18e, 0x18d), // KEY_CALENDAR
    (0x18f, 0x241), // KEY_TASKMANAGER
    (0x190, 0x242), // KEY_JOURNAL
    (0x191, 219),   // KEY_FINANCE
    (0x192, 140),   // KEY_CALC
    (0x193, 0x183), // KEY_PLAYER
    (0x194, 144),   // KEY_FILE
    (0x196, 150),   // KEY_WWW
    (0x199, 216),   // KEY_CHAT
    (0x19c, 0x1b1), // KEY_LOGOFF
    (0x19e, 152),   // KEY_COFFEE
    (0x19f, 0x243), // KEY_CONTROLPANEL
    (0x1a2, 0x244), // KEY_APPSELECT
    (0x1a3, 0x197), // KEY_NEXT
    (0x1a4, 0x19c), // KEY_PREVIOUS
    (0x1a6, 138),   // KEY_HELP
    (0x1a7, 235),   // KEY_DOCUMENTS
    (0x1ab, 0x1b0), // KEY_SPELLCHECK
    (0x1ae, 0x176), // KEY_KEYBOARD
    (0x1b1, 0x245), // KEY_SCREENSAVER
    (0x1b4, 144),   // KEY_FILE
    (0x1b6, 0x1ba), // KEY_IMAGES
    (0x1b7, 0x188), // KEY_AUDIO
    (0x1b8, 0x189), // KEY_VIDEO
    (0x1bc, 0x1ae), // KEY_MESSENGER
    (0x1bd, 0x166), // KEY_INFO
    (0x1cb, 0x247), // KEY_ASSISTANT
    (0x1cc, 0x254), // KEY_ACTION_ON_SELECTION
    (0x1cd, 0x255), // KEY_CONTEXTUAL_INSERT
    (0x1ce, 0x256), // KEY_CONTEXTUAL_QUERY
    (0x201, 181),   // KEY_NEW
    (0x202, 134),   // KEY_OPEN
    (0x203, 206),   // KEY_CLOSE
    (0x204, 174),   // KEY_EXIT
    (0x207, 234),   // KEY_SAVE
    (0x208, 210),   // KEY_PRINT
    (0x209, 130),   // KEY_PROPS
    (0x21a, 131),   // KEY_UNDO
    (0x21b, 133),   // KEY_COPY
    (0x21c, 137),   // KEY_CUT
    (0x21d, 135),   // KEY_PASTE
    (0x21f, 136),   // KEY_FIND
    (0x221, 217),   // KEY_SEARCH
    (0x222, 0x162), // KEY_GOTO
    (0x223, 172),   // KEY_HOMEPAGE
    (0x224, 158),   // KEY_BACK
    (0x225, 159),   // KEY_FORWARD
    (0x226, 128),   // KEY_STOP
    (0x227, 173),   // KEY_REFRESH
    (0x22a, 156),   // KEY_BOOKMARKS
    (0x22d, 0x1a2), // KEY_ZOOMIN
    (0x22e, 0x1a3), // KEY_ZOOMOUT
    (0x22f, 0x1a4), // KEY_ZOOMRESET
    (0x232, 0x174), // KEY_FULL_SCREEN
    (0x233, 177),   // KEY_SCROLLUP
    (0x234, 178),   // KEY_SCROLLDOWN
    (0x23d, 176),   // KEY_EDIT
    (0x25f, 223),   // KEY_CANCEL
    (0x269, 110),   // KEY_INSERT
    (0x26a, 111),   // KEY_DELETE
    (0x279, 182),   // KEY_REDO
    (0x289, 232),   // KEY_REPLY
    (0x28b, 233),   // KEY_FORWARDMAIL
    (0x28c, 231),   // KEY_SEND
    (0x29d, 0x248), // KEY_KBD_LAYOUT_NEXT
    (0x29f, 120),   // KEY_SCALE
    (0x2a2, 204),   // KEY_ALL_APPLICATIONS
    (0x2c7, 0x260), // KEY_KBDINPUTASSIST_PREV
    (0x2c8, 0x261), // KEY_KBDINPUTASSIST_NEXT
    (0x2c9, 0x262), // KEY_KBDINPUTASSIST_PREVGROUP
    (0x2ca, 0x263), // KEY_KBDINPUTASSIST_NEXTGROUP
    (0x2cb, 0x264), // KEY_KBDINPUTASSIST_ACCEPT
    (0x2cc, 0x265), // KEY_KBDINPUTASSIST_CANCEL
];
