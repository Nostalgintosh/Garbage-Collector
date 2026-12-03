#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]

use std::fs;
use std::process::Command;

#[test]
fn explicit_cache_report_is_read_only() {
    let home = std::env::temp_dir().join(format!("tgc_preview_{}", std::process::id()));
    let cache = match std::env::consts::OS {
        "macos" => home.join("Library/Caches/Fixture"),
        "linux" => home.join("xdg-cache/Fixture"),
        "windows" => home.join("local-app-data/Fixture/Cache"),
        _ => unreachable!(),
    };
    let file = cache.join("nested").join("payload");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let payload = b"isolated cache fixture";
    fs::write(&file, payload).unwrap();

    #[cfg(unix)]
    {
        let unrelated = home.join("unrelated");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("large-file"), [0u8; 4096]).unwrap();
        std::os::unix::fs::symlink(&unrelated, cache.join("linked")).unwrap();
    }

    let ledger = home.join("ledger.dat");
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tgc"))
            .args(args)
            .arg("--no-color")
            .env("HOME", &home)
            .env("XDG_CACHE_HOME", home.join("xdg-cache"))
            .env("LOCALAPPDATA", home.join("local-app-data"))
            .env("TGC_DD_LEDGER", &ledger)
            .output()
            .unwrap()
    };
    let result = invoke(&["cache-preview", "Fixture"]);
    assert!(result.status.success(), "{result:?}");
    let report = String::from_utf8(result.stdout).unwrap();
    assert!(report.contains(&format!("({} bytes)", payload.len())));
    assert!(report.contains("app ownership is unverified"));

    assert_eq!(
        invoke(&["cache-preview", "../Fixture"]).status.code(),
        Some(12)
    );
    assert_eq!(
        invoke(&["cache-preview", "Fixture", "--execute"])
            .status
            .code(),
        Some(12)
    );
    if cfg!(not(target_os = "macos")) {
        assert_eq!(invoke(&["sweep", "--execute"]).status.code(), Some(12));
    }

    assert_eq!(fs::read(&file).unwrap(), payload);
    assert!(!ledger.exists());
    fs::remove_dir_all(home).unwrap();
}
