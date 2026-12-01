use std::process::Command;

const EXE: &str = env!("CARGO_BIN_EXE_pe-inspect");

#[test]
fn help() {
    let result = Command::new(EXE).arg("--help").output().unwrap();
    assert!(result.status.success());
    assert!(result.stdout.starts_with(b"Usage: pe-inspect"));
    assert!(result.stderr.is_empty());
}

#[cfg(windows)]
#[test]
fn batch_order() {
    use std::path::{Path, PathBuf};

    let first = Path::new(EXE);
    let second = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join("kernel32.dll");
    let batch = Command::new(EXE)
        .arg(first)
        .arg("-H")
        .args(["--jobs", "2"])
        .arg("--")
        .arg(&second)
        .output()
        .unwrap();
    assert!(batch.status.success());
    assert!(batch.stderr.is_empty());

    let mut expected = Vec::new();
    for path in [first, second.as_path()] {
        let single = Command::new(EXE).arg("-H").arg(path).output().unwrap();
        assert!(single.status.success());
        assert!(single.stderr.is_empty());
        if !expected.is_empty() {
            expected.push(b'\n');
        }
        expected.extend_from_slice(format!("== {} ==\n\n", path.display()).as_bytes());
        expected.extend_from_slice(&single.stdout);
    }
    assert_eq!(batch.stdout, expected);
}

#[cfg(windows)]
#[test]
fn batch_partial_failure() {
    use std::path::Path;

    let valid = Path::new(EXE);
    let malformed = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let result = Command::new(EXE)
        .arg("-H")
        .args(["-j", "2"])
        .arg(&malformed)
        .arg(&malformed)
        .arg(valid)
        .arg(valid)
        .output()
        .unwrap();

    assert_eq!(result.status.code(), Some(1));
    let stdout = String::from_utf8(result.stdout).unwrap();
    let heading = format!("== {} ==\n\nFormat", valid.display());
    assert!(stdout.starts_with(&heading));
    assert_eq!(stdout.matches(&heading).count(), 2);
    assert!(!stdout.contains(&malformed.display().to_string()));
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(stderr.contains(&malformed.display().to_string()));
    assert_eq!(stderr.matches("not a PE file (no MZ header)").count(), 2);
}

#[test]
fn invalid_jobs() {
    for args in [&["-j"][..], &["--jobs", "0"], &["-j", "-1"]] {
        let result = Command::new(EXE).args(args).output().unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(stderr.contains("needs a number greater than 0"));
    }
}
