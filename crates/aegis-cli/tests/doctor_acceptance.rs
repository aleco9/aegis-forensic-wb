use serde_json::Value;
use std::net::TcpListener;
use std::process::Command;
use tempfile::tempdir;

const BIN: &str = env!("CARGO_BIN_EXE_aegis-wb");

const EXPECTED_CHECK_IDS: [&str; 7] = [
    "native_hal_ffi",
    "storage_enumeration",
    "data_dir_and_policy",
    "audit_ledger_integrity",
    "os_write_block_layer",
    "daemon_and_sidecars",
    "forensic_reporting_bridge",
];

fn unused_loopback_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().expect("local_addr").to_string()
}

#[test]
fn doctor_format_json_succeeds_with_seven_checks() {
    let dir = tempdir().unwrap();

    for format_args in [&["--format", "json"][..], &["--json"][..]] {
        let output = Command::new(BIN)
            .arg("--data-dir")
            .arg(dir.path())
            .arg("doctor")
            .args(format_args)
            .output()
            .expect("execute aegis-wb doctor");

        assert_eq!(
            output.status.code(),
            Some(0),
            "expected exit 0 for {:?}, stderr: {}",
            format_args,
            String::from_utf8_lossy(&output.stderr)
        );

        let report: Value =
            serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON DoctorReport");

        assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(report["summary"]["total"], 7);
        assert_eq!(report["summary"]["failed"], 0);
        let overall = report["overall_status"].as_str().unwrap_or("");
        assert!(
            overall == "PASS" || overall == "WARN",
            "unexpected overall_status: {overall}"
        );

        let checks = report["checks"].as_array().expect("checks array");
        assert_eq!(checks.len(), 7);
        for id in EXPECTED_CHECK_IDS {
            assert!(
                checks.iter().any(|c| c["id"] == id),
                "missing expected diagnostic check '{id}'"
            );
        }
    }
}

#[test]
fn doctor_text_and_strict_warn_exit_codes() {
    let dir = tempdir().unwrap();
    let unused_addr = unused_loopback_addr();

    let text_out = Command::new(BIN)
        .arg("--data-dir")
        .arg(dir.path())
        .env("AEGIS_BIND_ADDR", &unused_addr)
        .arg("doctor")
        .arg("--text")
        .output()
        .expect("execute aegis-wb doctor --text");

    assert_eq!(
        text_out.status.code(),
        Some(0),
        "expected exit 0 for doctor --text, stderr: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        stdout.contains(&format!(
            "Aegis Forensic Write Blocker Doctor v{}",
            env!("CARGO_PKG_VERSION")
        )),
        "unexpected text header: {stdout}"
    );
    assert!(
        stdout.contains("Overall:"),
        "missing summary line: {stdout}"
    );

    // Force at least one WARN check (empty PATH removes uv/aegis-report; unused AEGIS_BIND_ADDR
    // ensures daemon TCP probe fails) and verify --strict exits with code 2 and valid JSON.
    let strict_out = Command::new(BIN)
        .arg("--data-dir")
        .arg(dir.path())
        .env("AEGIS_BIND_ADDR", &unused_addr)
        .env("PATH", "")
        .args(["doctor", "--strict", "--format", "json"])
        .output()
        .expect("execute aegis-wb doctor --strict --format json");

    assert_eq!(
        strict_out.status.code(),
        Some(2),
        "expected exit 2 for --strict with WARN checks, stdout: {}, stderr: {}",
        String::from_utf8_lossy(&strict_out.stdout),
        String::from_utf8_lossy(&strict_out.stderr)
    );

    let report: Value =
        serde_json::from_slice(&strict_out.stdout).expect("strict output must be valid JSON");
    assert_eq!(report["overall_status"], "WARN");
    assert_eq!(report["summary"]["failed"], 0);
    assert!(
        report["summary"]["warnings"].as_u64().unwrap_or(0) >= 1,
        "expected at least 1 warning"
    );
}

#[test]
fn doctor_unwritable_data_dir_emits_fail_json_and_exits_one() {
    let dir = tempdir().unwrap();

    // Case 1: regular file path passed as --data-dir (works across all platforms & root/non-root)
    let blocking_file = dir.path().join("not_a_dir");
    std::fs::write(&blocking_file, b"blocking-file").unwrap();

    let out_file = Command::new(BIN)
        .arg("--data-dir")
        .arg(&blocking_file)
        .args(["doctor", "--format", "json"])
        .output()
        .expect("execute doctor with file as data-dir");

    assert_eq!(
        out_file.status.code(),
        Some(1),
        "expected exit 1 on unwritable file data-dir"
    );
    let report: Value =
        serde_json::from_slice(&out_file.stdout).expect("must emit valid JSON even on FAIL");
    assert_eq!(report["overall_status"], "FAIL");
    assert!(report["summary"]["failed"].as_u64().unwrap_or(0) >= 1);

    // Case 2: chmod 0555 read-only directory on Unix when running non-root
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let is_root = Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim() == "0")
            .unwrap_or(false);

        if !is_root {
            let ro_dir = dir.path().join("readonly_dir");
            std::fs::create_dir(&ro_dir).unwrap();
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

            let out_ro = Command::new(BIN)
                .arg("--data-dir")
                .arg(&ro_dir)
                .args(["doctor", "--format", "json"])
                .output()
                .expect("execute doctor with chmod 0555 data-dir");

            // Restore permissions so tempdir cleanup succeeds cleanly
            let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755));

            assert_eq!(
                out_ro.status.code(),
                Some(1),
                "expected exit 1 on chmod 0555 data-dir"
            );
            let ro_report: Value = serde_json::from_slice(&out_ro.stdout)
                .expect("must emit valid JSON on chmod 0555 FAIL");
            assert_eq!(ro_report["overall_status"], "FAIL");
            assert!(ro_report["summary"]["failed"].as_u64().unwrap_or(0) >= 1);
        }
    }
}

#[test]
fn doctor_conflicting_format_flags_fail_with_nonzero_exit() {
    let dir = tempdir().unwrap();
    let invalid_invocations: &[&[&str]] = &[
        &["doctor", "--json", "--text"],
        &["doctor", "--json", "--format", "text"],
        &["doctor", "--text", "--format", "json"],
    ];

    for args in invalid_invocations {
        let output = Command::new(BIN)
            .arg("--data-dir")
            .arg(dir.path())
            .args(*args)
            .output()
            .expect("execute invalid doctor flag combo");

        assert!(
            !output.status.success(),
            "expected non-zero exit for conflicting flags {:?}",
            args
        );
    }
}
