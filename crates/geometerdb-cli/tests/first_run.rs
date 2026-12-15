//! Exercise the actual examples without inheriting a configured production database.
use std::process::Command;

#[test]
fn first_run() {
    let temp = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_geometerdb"))
            .env_remove("GEOMETERDB_POSTGRES_URL")
            .current_dir(temp.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run(&[
        "put",
        "customer_418",
        "billing.cap",
        "5000",
        "--branch",
        "billing",
    ]);
    run(&["allow", "support_bot", "--branch", "billing"]);
    assert!(run(&["ask", "--agent", "support_bot", "credit cap"]).contains("5000"));
    assert!(run(&["status"]).contains("Active Fact Count:  1"));
    run(&["init", "--template", "support", "--db", "support.db"]);
    for path in ["customers.csv", "policies.json"] {
        let file = format!("{}/../../examples/{path}", env!("CARGO_MANIFEST_DIR"));
        run(&["import", &file, "--db", "support.db"]);
    }
    assert!(run(&[
        "ask",
        "--db",
        "support.db",
        "--agent",
        "support_bot",
        "--for",
        "customer_418",
        "credit"
    ])
    .contains("5000"));
    let out = Command::new(env!("CARGO_BIN_EXE_geometerdb"))
        .env("GEOMETERDB_POSTGRES_URL", "invalid")
        .current_dir(temp.path())
        .arg("demo")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout).unwrap().contains("$5,000"));
}
