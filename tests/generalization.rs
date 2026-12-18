//! Out-of-room check. Builds tests/generalization/keyboard_probe.c with MinGW when available and
//! verifies generic answers. The reference hashes below were computed independently in Python
//! (ror13-add over the ASCII name, 32-bit), not with this tool.
use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

const GETASYNCKEYSTATE_ROR13: &str = "0x2B245A7A";
const TOUNICODEEX_ROR13: &str = "0xA0D68FBF"; // not imported by the probe: negative control

fn mingw() -> bool {
    Command::new("x86_64-w64-mingw32-gcc")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn build_probe() -> PathBuf {
    let src =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/generalization/keyboard_probe.c");
    let out = std::env::temp_dir().join(format!("keydis-probe-{}.exe", std::process::id()));
    let status = Command::new("x86_64-w64-mingw32-gcc")
        .args(["-O0", "-o"])
        .arg(&out)
        .arg(&src)
        .status()
        .expect("mingw runs");
    assert!(status.success(), "probe must compile");
    out
}

fn run(args: &[&str], path: &PathBuf) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_keydis-inspector"))
        .args(args)
        .arg("--input")
        .arg(path)
        .output()
        .expect("binary runs");
    assert!(
        out.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON")
}

fn task(v: &Value, n: u64) -> &Value {
    v["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["task"] == n)
        .expect("task present")
}

#[test]
fn probe_answers_come_from_evidence_not_from_the_room() {
    if !mingw() {
        eprintln!("skipped: x86_64-w64-mingw32-gcc not installed");
        return;
    }
    let path = build_probe();

    // The import is found by category, not by a hard-coded sample answer.
    let api = run(&["api", "--category", "keyboard"], &path);
    let names: Vec<&str> = api
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"GetAsyncKeyState"));

    // Hash named by the question resolves to the imported API...
    let w = run(
        &["tasks", "--hash", GETASYNCKEYSTATE_ROR13, "--vk", "0x14"],
        &path,
    );
    assert_eq!(task(&w, 7)["status"], "hash_matched_import");
    assert_eq!(task(&w, 7)["answer"], "GetAsyncKeyState");
    // ...and the VK code named by the question maps through the Windows table.
    assert_eq!(task(&w, 8)["answer"], "VK_CAPITAL");

    // Negative control: a hash of a name that is not imported stays open.
    let neg = run(&["tasks", "--hash", TOUNICODEEX_ROR13], &path);
    assert_eq!(task(&neg, 7)["status"], "inconclusive");
    assert!(task(&neg, 7)["answer"].is_null());

    std::fs::remove_file(&path).ok();
}
