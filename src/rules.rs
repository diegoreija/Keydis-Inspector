//! Exact Windows API name rules shared by every command that classifies imports.
//!
//! Names are compared case-insensitively and as whole words. Substring matching is
//! deliberately not used: `RegOpenKeyExA` must not be classified as "key" and
//! `SendMessageW` must not be classified as "send".

/// (category, API names). Names are lowercase.
pub const RULES: &[(&str, &[&str])] = &[
    (
        "keyboard_capture",
        &[
            "getasynckeystate",
            "getkeystate",
            "getkeyboardstate",
            "setwindowshookexa",
            "setwindowshookexw",
            "getrawinputdata",
        ],
    ),
    (
        "keyboard_text_conversion",
        &[
            "tounicode",
            "tounicodeex",
            "mapvirtualkeya",
            "mapvirtualkeyw",
            "mapvirtualkeyexa",
            "mapvirtualkeyexw",
        ],
    ),
    (
        "network_io",
        &[
            "httpsendrequesta",
            "httpsendrequestw",
            "winhttpsendrequest",
            "internetwritefile",
            "wsasend",
            "send",
            "sendto",
            "connect",
            "wsaconnect",
            "winhttpconnect",
            "internetconnecta",
            "internetconnectw",
        ],
    ),
    (
        "cryptography",
        &[
            "cryptencrypt",
            "cryptdecrypt",
            "bcryptencrypt",
            "bcryptdecrypt",
            "cryptimportkey",
            "bcryptgeneratekey",
            "cryptacquirecontexta",
            "cryptacquirecontextw",
        ],
    ),
    (
        "persistence",
        &[
            "regsetvalueexa",
            "regsetvalueexw",
            "createservicea",
            "createservicew",
            "startservicea",
            "startservicew",
            "movefileexa",
            "movefileexw",
        ],
    ),
    (
        "process_injection",
        &[
            "writeprocessmemory",
            "virtualallocex",
            "createremotethread",
            "ntwritevirtualmemory",
            "queueuserapc",
            "ntcreatethreadex",
        ],
    ),
    (
        "process_launch",
        &[
            "createprocessa",
            "createprocessw",
            "shellexecutea",
            "shellexecutew",
            "shellexecuteexa",
            "shellexecuteexw",
            "winexec",
        ],
    ),
    ("clipboard_access", &["getclipboarddata", "openclipboard"]),
    ("screen_capture", &["bitblt", "printwindow", "getdc"]),
    (
        "file_operations",
        &[
            "createfilea",
            "createfilew",
            "writefile",
            "readfile",
            "deletefilea",
            "deletefilew",
        ],
    ),
    (
        "anti_debugging",
        &[
            "isdebuggerpresent",
            "checkremotedebuggerpresent",
            "ntqueryinformationprocess",
        ],
    ),
    (
        "dynamic_api_loading",
        &[
            "getprocaddress",
            "loadlibrarya",
            "loadlibraryw",
            "loadlibraryexa",
            "loadlibraryexw",
            "ldrgetprocedureaddress",
        ],
    ),
];

/// All rule categories that contain the given import name (exact, case-insensitive).
pub fn categories_for(api: &str) -> Vec<&'static str> {
    RULES
        .iter()
        .filter(|(_, names)| names.iter().any(|n| n.eq_ignore_ascii_case(api)))
        .map(|(category, _)| *category)
        .collect()
}

/// Names of every rule category, in table order.
pub fn category_names() -> Vec<&'static str> {
    RULES.iter().map(|(c, _)| *c).collect()
}

/// Rule categories selected by a user-facing name. Accepts short aliases
/// (`keyboard`, `network`, `crypto`) and every exact rule category name.
pub fn expand_category(name: &str) -> Option<Vec<&'static str>> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "keyboard" => Some(vec!["keyboard_capture", "keyboard_text_conversion"]),
        "network" => Some(vec!["network_io"]),
        "crypto" => Some(vec!["cryptography"]),
        _ => RULES
            .iter()
            .find(|(c, _)| *c == lower)
            .map(|(c, _)| vec![*c]),
    }
}

/// Every API name listed under the given categories.
pub fn apis_in(categories: &[&str]) -> Vec<&'static str> {
    RULES
        .iter()
        .filter(|(c, _)| categories.contains(c))
        .flat_map(|(_, names)| names.iter().copied())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benign_names_map_to_expected_categories() {
        assert_eq!(
            categories_for("ToUnicodeEx"),
            vec!["keyboard_text_conversion"]
        );
        assert_eq!(categories_for("GetAsyncKeyState"), vec!["keyboard_capture"]);
        assert!(categories_for("BogusFunction").is_empty());
    }

    #[test]
    fn substrings_do_not_match() {
        assert!(categories_for("RegOpenKeyExA").is_empty());
        assert!(categories_for("SendMessageW").is_empty());
        assert!(categories_for("GetKeyboardLayout").is_empty());
        assert_eq!(categories_for("ReadFile"), vec!["file_operations"]);
        assert_eq!(
            categories_for("CreateRemoteThread"),
            vec!["process_injection"]
        );
    }

    #[test]
    fn category_aliases_expand() {
        assert_eq!(expand_category("keyboard").unwrap().len(), 2);
        assert_eq!(expand_category("network"), Some(vec!["network_io"]));
        assert_eq!(
            expand_category("Process_Injection"),
            Some(vec!["process_injection"])
        );
        assert!(expand_category("nope").is_none());
    }
}
