//! Integration tests for format-agnostic commands. Inputs are synthetic or system files; nothing is executed.
use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_keydis-inspector"))
        .args(args)
        .output()
        .expect("binary runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn temp_file(name: &str, content: &[u8]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("keydis-test-{}-{name}", std::process::id()));
    std::fs::write(&path, content).unwrap();
    path
}

#[test]
fn info_reports_unknown_format_for_plain_text() {
    let path = temp_file("plain.txt", b"just some text, not an executable at all\n");
    let (ok, stdout) = run(&["info", "--input", path.to_str().unwrap()]);
    std::fs::remove_file(&path).ok();
    assert!(ok);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["format"], "unknown");
    assert!(v["sections"].is_null());
}

#[test]
fn info_reports_invalid_for_truncated_pe_magic() {
    let path = temp_file("truncated.exe", b"MZ\x00\x00\x01");
    let (ok, stdout) = run(&["info", "--input", path.to_str().unwrap()]);
    std::fs::remove_file(&path).ok();
    assert!(ok);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["format"], "invalid");
    assert!(v["error"].is_string());
}

#[test]
fn analyze_and_report_succeed_on_elf_system_binary() {
    // Only runs where a system ELF binary exists (Linux CI runners).
    let candidates = ["/bin/ls", "/usr/bin/ls"];
    let Some(path) = candidates.iter().find(|p| std::path::Path::new(p).exists()) else {
        return;
    };
    let (ok, stdout) = run(&["info", "--input", path]);
    assert!(ok);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    // Same test on Linux (ELF, ".text") and macOS (Mach-O, "__text"): the format follows the OS.
    let (expected_format, text_section) = if cfg!(target_os = "macos") {
        ("Mach-O", "__text")
    } else {
        ("ELF", ".text")
    };
    assert_eq!(v["format"], expected_format);
    assert!(v["sections"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["name"] == text_section));

    let out = std::env::temp_dir().join(format!("keydis-report-{}.json", std::process::id()));
    let (ok, _) = run(&["report", "--input", path, "--output", out.to_str().unwrap()]);
    assert!(ok, "report must not fail on non-PE input");
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    std::fs::remove_file(&out).ok();
    assert_eq!(report["schema_version"], 4);
    assert_eq!(report["binary"]["format"], expected_format);
}

#[test]
fn rules_command_lists_exact_categories() {
    let (ok, stdout) = run(&["rules"]);
    assert!(ok);
    assert!(stdout.contains("keyboard_capture"));
    assert!(stdout.contains("cryptography"));
}

#[test]
fn unknown_api_category_is_rejected() {
    let path = temp_file("api.bin", b"MZ-not-really-a-pe");
    let out = Command::new(env!("CARGO_BIN_EXE_keydis-inspector"))
        .args([
            "api",
            "--input",
            path.to_str().unwrap(),
            "--category",
            "nonsense",
        ])
        .output()
        .unwrap();
    std::fs::remove_file(&path).ok();
    assert!(!out.status.success());
}
