//! End-to-end tests that run the real `detect-agent` binary.

use std::path::PathBuf;
use std::process::{Command, Output};

fn workspace_rules() -> PathBuf {
    // cargo runs integration tests with the crate directory as cwd.
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn temp_db(name: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("detect-agent-test-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    path
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_detect-agent"))
        .args(args)
        .output()
        .expect("failed to run detect-agent")
}

#[test]
fn missing_explicit_config_fails() {
    let db = temp_db("scan");
    let rules = workspace_rules();
    let output = run(&[
        "--rules",
        rules.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--iterations",
        "1",
        "--config",
        "/nonexistent-detect-config.toml",
    ]);
    // An explicitly missing config file must fail cleanly (checked below),
    // while a scan with an existing config is covered by the next test.
    assert!(
        !output.status.success(),
        "missing explicit config should fail: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let _ = std::fs::remove_file(&db);
}

#[test]
fn scan_with_config_file_succeeds() {
    let db = temp_db("scan-ok");
    let config = temp_db("config.toml");
    std::fs::write(
        &config,
        format!(
            "rules_dir = {:?}\ndb_path = {:?}\niterations = 1\n",
            workspace_rules().to_str().unwrap(),
            db.to_str().unwrap()
        ),
    )
    .unwrap();

    let output = run(&["--config", config.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "scan should succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(db.exists(), "database file should be created");
    assert!(
        std::fs::metadata(&db).unwrap().len() > 0,
        "database should not be empty"
    );

    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&config);
}

#[test]
fn help_lists_main_options() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    for flag in ["--rules", "--db", "--api-listen", "--api-token", "--config"] {
        assert!(text.contains(flag), "help should mention {flag}");
    }
}
