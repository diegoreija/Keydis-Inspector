//! Windows virtual-key code names (winuser.h). Names are a fixed Windows standard,
//! not something recovered from the sample. Unknown codes return None.

const NAMED: &[(u64, &str)] = &[
    (0x01, "VK_LBUTTON"),
    (0x02, "VK_RBUTTON"),
    (0x03, "VK_CANCEL"),
    (0x04, "VK_MBUTTON"),
    (0x05, "VK_XBUTTON1"),
    (0x06, "VK_XBUTTON2"),
    (0x08, "VK_BACK"),
    (0x09, "VK_TAB"),
    (0x0C, "VK_CLEAR"),
    (0x0D, "VK_RETURN"),
    (0x10, "VK_SHIFT"),
    (0x11, "VK_CONTROL"),
    (0x12, "VK_MENU"),
    (0x13, "VK_PAUSE"),
    (0x14, "VK_CAPITAL"),
    (0x15, "VK_KANA"),
    (0x17, "VK_JUNJA"),
    (0x18, "VK_FINAL"),
    (0x19, "VK_HANJA"),
    (0x1B, "VK_ESCAPE"),
    (0x1C, "VK_CONVERT"),
    (0x1D, "VK_NONCONVERT"),
    (0x1E, "VK_ACCEPT"),
    (0x1F, "VK_MODECHANGE"),
    (0x20, "VK_SPACE"),
    (0x21, "VK_PRIOR"),
    (0x22, "VK_NEXT"),
    (0x23, "VK_END"),
    (0x24, "VK_HOME"),
    (0x25, "VK_LEFT"),
    (0x26, "VK_UP"),
    (0x27, "VK_RIGHT"),
    (0x28, "VK_DOWN"),
    (0x29, "VK_SELECT"),
    (0x2A, "VK_PRINT"),
    (0x2B, "VK_EXECUTE"),
    (0x2C, "VK_SNAPSHOT"),
    (0x2D, "VK_INSERT"),
    (0x2E, "VK_DELETE"),
    (0x2F, "VK_HELP"),
    (0x5B, "VK_LWIN"),
    (0x5C, "VK_RWIN"),
    (0x5D, "VK_APPS"),
    (0x5F, "VK_SLEEP"),
    (0x6A, "VK_MULTIPLY"),
    (0x6B, "VK_ADD"),
    (0x6C, "VK_SEPARATOR"),
    (0x6D, "VK_SUBTRACT"),
    (0x6E, "VK_DECIMAL"),
    (0x6F, "VK_DIVIDE"),
    (0x90, "VK_NUMLOCK"),
    (0x91, "VK_SCROLL"),
    (0xA0, "VK_LSHIFT"),
    (0xA1, "VK_RSHIFT"),
    (0xA2, "VK_LCONTROL"),
    (0xA3, "VK_RCONTROL"),
    (0xA4, "VK_LMENU"),
    (0xA5, "VK_RMENU"),
    (0xBA, "VK_OEM_1"),
    (0xBB, "VK_OEM_PLUS"),
    (0xBC, "VK_OEM_COMMA"),
    (0xBD, "VK_OEM_MINUS"),
    (0xBE, "VK_OEM_PERIOD"),
    (0xBF, "VK_OEM_2"),
    (0xC0, "VK_OEM_3"),
    (0xDB, "VK_OEM_4"),
    (0xDC, "VK_OEM_5"),
    (0xDD, "VK_OEM_6"),
    (0xDE, "VK_OEM_7"),
    (0xDF, "VK_OEM_8"),
    (0xE2, "VK_OEM_102"),
    (0xE5, "VK_PROCESSKEY"),
    (0xE7, "VK_PACKET"),
];

/// Windows name for a virtual-key code, or None when the code is not a standard VK value.
pub fn name(code: u64) -> Option<String> {
    if let Some((_, n)) = NAMED.iter().find(|(c, _)| *c == code) {
        return Some((*n).to_string());
    }
    match code {
        0x30..=0x39 => Some(format!("VK_{}", code - 0x30)),
        0x41..=0x5A => Some(format!("VK_{}", (code as u8) as char)),
        0x60..=0x69 => Some(format!("VK_NUMPAD{}", code - 0x60)),
        0x70..=0x87 => Some(format!("VK_F{}", code - 0x6F)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_codes_resolve() {
        assert_eq!(name(0x14).as_deref(), Some("VK_CAPITAL"));
        assert_eq!(name(0x0D).as_deref(), Some("VK_RETURN"));
        assert_eq!(name(0x41).as_deref(), Some("VK_A"));
        assert_eq!(name(0x70).as_deref(), Some("VK_F1"));
        assert_eq!(name(0x87).as_deref(), Some("VK_F24"));
        assert_eq!(name(0x60).as_deref(), Some("VK_NUMPAD0"));
    }

    #[test]
    fn unknown_codes_are_none() {
        assert_eq!(name(0x00), None);
        assert_eq!(name(0x07), None);
        assert_eq!(name(0x1234), None);
    }
}
