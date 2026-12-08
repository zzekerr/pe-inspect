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

#[cfg(windows)]
fn broken_exe() -> std::path::PathBuf {
    use std::path::Path;

    let mut bytes = std::fs::read(EXE).unwrap();
    let pe = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    let optional = pe + 24;
    let directories = match u16::from_le_bytes(bytes[optional..optional + 2].try_into().unwrap()) {
        0x10b => optional + 96,
        0x20b => optional + 112,
        magic => panic!("unexpected magic {magic:#x}"),
    };
    let import = directories + 8;
    assert_ne!(bytes[import..import + 8], [0; 8]);
    bytes[import..import + 4].copy_from_slice(&0xffff_0000_u32.to_le_bytes());
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("broken.exe");
    std::fs::write(&path, bytes).unwrap();
    path
}

#[cfg(windows)]
#[test]
fn partial_report() {
    let broken = broken_exe();
    let error = "imports: RVA is not inside any section";

    let result = Command::new(EXE).arg("-a").arg(&broken).output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.starts_with("Format"));
    assert!(stdout.contains("\nSections ("));
    assert!(!stdout.contains("Imports ("));
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(stderr.trim_end(), format!("pe-inspect: {error}"));

    let result = Command::new(EXE).arg("-i").arg(&broken).output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8(result.stderr).unwrap().contains(error));

    let result = Command::new(EXE)
        .args(["-H", "-i", "-j", "2"])
        .arg(&broken)
        .arg(&broken)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    let stdout = String::from_utf8(result.stdout).unwrap();
    let heading = format!("== {} ==\n\nFormat", broken.display());
    assert_eq!(stdout.matches(&heading).count(), 2);
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(stderr.matches(error).count(), 2);
}

#[cfg(windows)]
#[test]
fn exports() {
    let dll = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join("kernel32.dll");
    let result = Command::new(EXE).arg("-e").arg(&dll).output().unwrap();
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.starts_with("Exports ("));
    assert!(stdout.contains("\n  KERNEL32.dll\n"));
    assert!(stdout.contains(" -> NTDLL."));
}
