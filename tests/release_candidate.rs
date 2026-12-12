#![cfg(target_os = "macos")]

use std::fs::{self, File, FileTimes, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let number = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("tgc-rc-{}-{number}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(fs::canonicalize(root).unwrap())
    }

    fn home(&self) -> PathBuf {
        self.0.join("home")
    }

    fn put(&self, relative: &str, bytes: &[u8], old: bool) -> PathBuf {
        let path = self.home().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        if old {
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_times(
                    FileTimes::new()
                        .set_modified(SystemTime::now() - Duration::from_secs(400 * 86400)),
                )
                .unwrap();
        }
        path
    }

    fn run(&self, args: &[&str], expected: i32) -> Output {
        let output = Command::new(env!("CARGO_BIN_EXE_tgc"))
            .env_clear()
            .env("HOME", self.home())
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin:/usr/sbin", self.0.join("tools").display()),
            )
            .env("TGC_TEST_REMOTE", self.0.join("remote"))
            .env("TGC_TEST_ROOT", &self.0)
            .args(["--no-color"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{args:?}\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn plan(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn trash(&self) -> PathBuf {
        self.home().join(".tgc_trash")
    }

    fn ledger(&self) -> PathBuf {
        self.home()
            .join("Library/Application Support/tgc/ledger.dat")
    }

    fn archives(&self, dir: &Path) -> Vec<String> {
        let mut result: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".tar.gz"))
            .collect();
        result.sort();
        result
    }

    fn transport(&self) -> PathBuf {
        let tools = self.0.join("tools");
        let remote = self.0.join("remote");
        fs::create_dir(&tools).unwrap();
        fs::create_dir(&remote).unwrap();
        let rclone = tools.join("rclone");
        // Test double for the documented command contract. Files stay inside this fixture.
        fs::write(&rclone, r#"#!/bin/sh
set -eu
case "$1" in
    listremotes)
        [ "$2" = --long ]
        if [ -f "$TGC_TEST_ROOT/local-backend" ]; then printf 'fixture: local\n'; else printf 'fixture: drive    Fixture description\n'; fi
        ;;
    copyto)
        [ "$2" = --immutable ] && [ "$3" = --checksum ] && [ "$4" = -- ]
        case "$6" in fixture:bucket/*) ;; *) exit 9 ;; esac
        target="$TGC_TEST_REMOTE/${6##*/}"
        if [ -e "$target" ]; then cmp "$5" "$target"; else cp "$5" "$target"; fi
        if [ -f "$TGC_TEST_ROOT/interrupt" ]; then
            case "$target" in *.tgc-recovery) exit 6 ;; esac
        fi
        ;;
    cat)
        [ "$2" = --count ] && [ "$4" = -- ]
        case "$5" in fixture:bucket/*) ;; *) exit 9 ;; esac
        if [ -f "$TGC_TEST_ROOT/bad-readback" ]; then
            case "$5" in *.tgc-recovery) printf 'wrong recovery data'; exit 0 ;; esac
        fi
        if [ -f "$TGC_TEST_ROOT/change-during-readback" ]; then
            case "$5" in
                *.tgc-recovery)
                    source=$(cat "$TGC_TEST_ROOT/change-during-readback")
                    printf 'updated during backup' > "$source"
                    ;;
            esac
        fi
        head -c "$3" "$TGC_TEST_REMOTE/${5##*/}"
        ;;
    *) exit 9 ;;
esac
"#).unwrap();
        fs::set_permissions(rclone, Permissions::from_mode(0o700)).unwrap();
        remote
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}

#[test]
fn aged_preview_and_apply_preserve_new_protected_open_and_changed_files() {
    let fixture = Fixture::new();
    let old = fixture.put(
        "Library/Caches/com.example.cache/thumbnails/nested/eligible.bin",
        b"old bytes",
        true,
    );
    let open = fixture.put(
        "Library/Caches/com.example.cache/thumbnails/open.bin",
        b"in use",
        true,
    );
    let _handle = File::open(&open).unwrap();
    let new = fixture.put(
        "Library/Caches/com.example.cache/thumbnails/nested/new.bin",
        b"new bytes",
        false,
    );
    let edited = fixture.put(
        "Library/Caches/com.example.cache/thumbnails/edited.bin",
        b"old before edit",
        true,
    );
    let protected = fixture.put(
        "Library/Caches/com.example.cache/thumbnails/keep/pinned.bin",
        b"pinned",
        true,
    );
    let late_pin = fixture.put(
        "Library/Caches/com.example.cache/thumbnails/late-pin.bin",
        b"pin after preview",
        true,
    );
    let apple = fixture.put("Library/Caches/com.apple.fixture/old.bin", b"system", true);
    let denied = fixture.put(
        "Library/Caches/com.example.cache/thumbnails/no-access.bin",
        b"private",
        true,
    );
    fs::set_permissions(&denied, Permissions::from_mode(0o000)).unwrap();
    let other = fixture.put(
        "Library/Application Support/Fixture/not-cache.bin",
        b"other",
        true,
    );
    symlink(
        &other,
        fixture
            .home()
            .join("Library/Caches/com.example.cache/thumbnails/linked.bin"),
    )
    .unwrap();
    fixture.run(
        &[
            "protect",
            "~/Library/Caches/com.example.cache/thumbnails/keep/",
        ],
        0,
    );
    let plan = fixture.plan("review.plan");
    let plan = plan.to_str().unwrap();
    let preview = fixture.run(&["sweep", "--aged-caches", "--plan", plan], 0);
    let preview = stdout(&preview);
    assert!(
        preview.contains("eligible.bin")
            && preview.contains("edited.bin")
            && preview.contains("late-pin.bin")
    );
    for path in [&open, &new, &protected, &apple, &other, &denied] {
        assert!(!preview.contains(path.file_name().unwrap().to_str().unwrap()));
    }
    assert!(!fixture.trash().exists());
    let arrived = fixture.put(
        "Library/Caches/com.example.cache/thumbnails/arrived.bin",
        b"added after preview",
        true,
    );
    fixture.run(
        &[
            "protect",
            "~/Library/Caches/com.example.cache/thumbnails/late-pin.bin",
        ],
        0,
    );
    fs::write(&edited, b"changed").unwrap();
    let apply = fixture.run(
        &[
            "sweep",
            "--aged-caches",
            "--plan",
            plan,
            "--execute",
            "--no-backup",
            "--force",
        ],
        8,
    );
    assert!(stdout(&apply).contains("eligible.bin"));
    assert!(!old.exists());
    for path in [
        &open, &new, &protected, &apple, &other, &edited, &arrived, &late_pin, &denied,
    ] {
        assert!(path.exists(), "expected original to survive at {path:?}");
    }
    let archives = fixture.archives(&fixture.trash());
    assert_eq!(archives.len(), 1);
    assert!(stdout(&fixture.run(&["restore", "--list"], 0)).contains(&archives[0]));
    fixture.run(&["restore", &archives[0]], 0);
    assert_eq!(fs::read(old).unwrap(), b"old bytes");
}

#[test]
fn aged_cache_scope_preserves_browser_and_editor_data_and_application_bundles() {
    let fixture = Fixture::new();
    let eligible = [
        (
            "Library/Caches/Microsoft Edge/Default/Cache/Cache_Data/old-edge.bin",
            b"edge".as_slice(),
        ),
        (
            "Library/Caches/Microsoft Edge/Profile 2/Code Cache/old-code.bin",
            b"code",
        ),
        (
            "Library/Caches/com.microsoft.edgemac/WebKit/NetworkCache/old-network.bin",
            b"network",
        ),
        (
            "Library/Caches/com.microsoft.VSCode/fsCachedData/old-editor.bin",
            b"editor",
        ),
        (
            "Library/Caches/Google/Chrome/Default/Cache/old-chrome.bin",
            b"chrome",
        ),
    ];
    let old: Vec<_> = eligible
        .iter()
        .map(|(path, bytes)| fixture.put(path, bytes, true))
        .collect();
    let protected = [
        (
            "Library/Caches/Microsoft Edge/Default/Cache/Cache_Data/recent.bin",
            false,
        ),
        (
            "Library/Caches/Microsoft Edge/Default/Cache/Updater.APP/Contents/old-updater",
            true,
        ),
        (
            "Library/Caches/Microsoft Edge/Profile 2/Storage/ext/data.bin",
            true,
        ),
        ("Library/Caches/Microsoft Edge/Default/History", true),
        (
            "Library/Caches/com.microsoft.edgemac/WebKit/CacheStorage/offline-site.bin",
            true,
        ),
        (
            "Library/Application Support/Microsoft Edge/Default/Bookmarks",
            true,
        ),
        ("Library/Application Support/Code/User/settings.json", true),
        (".vscode/extensions/example/extension.js", true),
        ("Library/Caches/unrelated/old-unrelated.bin", true),
        (
            "Applications/Microsoft Edge.app/Contents/old-executable",
            true,
        ),
    ];
    let kept: Vec<_> = protected
        .iter()
        .map(|(path, old)| fixture.put(path, b"keep", *old))
        .collect();
    let linked = fixture
        .home()
        .join("Library/Caches/Microsoft Edge/Default/GPUCache");
    symlink(kept[2].parent().unwrap(), &linked).unwrap();

    let plan = fixture.plan("reviewed.plan");
    let plan = plan.to_str().unwrap();
    let preview = fixture.run(&["sweep", "--aged-caches", "--plan", plan], 0);
    assert!(stdout(&preview).contains("5 eligible cache file(s)"));
    let saved = fs::read_to_string(plan).unwrap();
    for path in &old {
        assert!(saved.contains(path.file_name().unwrap().to_str().unwrap()));
        assert!(path.is_file());
    }
    for path in &kept {
        assert!(!saved.contains(path.file_name().unwrap().to_str().unwrap()));
    }
    assert!(!fixture.trash().exists());
    fixture.run(
        &[
            "sweep",
            "--aged-caches",
            "--plan",
            plan,
            "--execute",
            "--no-backup",
        ],
        0,
    );
    assert_eq!(fixture.archives(&fixture.trash()).len(), old.len());
    assert!(old.iter().all(|path| !path.exists()));
    for path in &kept {
        assert_eq!(fs::read(path).unwrap(), b"keep", "{path:?}");
    }
    assert!(fs::symlink_metadata(linked).unwrap().is_symlink());
}

#[test]
fn restore_refuses_ambiguity_conflict_and_failed_protection_without_losing_archives() {
    let fixture = Fixture::new();
    let first = fixture.put("Library/Caches/one/thumbnails/shared.bin", b"first", true);
    let second = fixture.put("Library/Caches/two/thumbnails/shared.bin", b"second", true);
    let plan = fixture.plan("pair.plan");
    let plan = plan.to_str().unwrap();
    fixture.run(&["sweep", "--aged-caches", "--plan", plan], 0);
    fixture.run(
        &[
            "sweep",
            "--aged-caches",
            "--plan",
            plan,
            "--execute",
            "--no-backup",
        ],
        0,
    );
    let archives = fixture.archives(&fixture.trash());
    assert_eq!(archives.len(), 2);
    let output = fixture.run(&["restore", "shared.bin"], 8);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(archives.iter().all(|id| stderr.contains(id)));
    assert!(!first.exists() && !second.exists());

    let id = &archives[0];
    let sidecar = fixture.trash().join(format!("{id}.tgc-recovery"));
    let raw = fs::read_to_string(&sidecar).unwrap();
    let original = fixture.home().join(raw.lines().last().unwrap());
    fs::write(&original, b"existing").unwrap();
    fixture.run(&["restore", id], 8);
    assert_eq!(fs::read(&original).unwrap(), b"existing");
    fs::remove_file(&original).unwrap();

    fs::create_dir_all(fixture.ledger().parent().unwrap()).unwrap();
    fs::write(fixture.ledger(), b"bad ledger").unwrap();
    fixture.run(&["restore", id], 12);
    assert!(!original.exists());
    assert!(sidecar.is_file() && fixture.trash().join(id).is_file());
    fs::remove_file(fixture.ledger()).unwrap();
    fixture.run(&["restore", id], 0);
    assert!(original.is_file());
}

#[test]
fn drive_gate_verifies_archive_and_metadata_and_restores_without_local_state() {
    let fixture = Fixture::new();
    let remote = fixture.transport();
    let original = fixture.put(
        "Library/Caches/example/thumbnails/nested/old.bin",
        b"recover from fixture transport",
        true,
    );
    fs::create_dir_all(
        fixture
            .home()
            .join("Library/CloudStorage/GoogleDrive-fixture/My Drive"),
    )
    .unwrap();
    fs::create_dir_all(
        fixture
            .home()
            .join("Library/CloudStorage/GoogleDrive-stale"),
    )
    .unwrap();
    let plan = fixture.plan("cloud.plan");
    let plan = plan.to_str().unwrap();
    fixture.run(&["sweep", "--aged-caches", "--plan", plan], 0);
    let apply = [
        "sweep",
        "--aged-caches",
        "--plan",
        plan,
        "--execute",
        "--force",
        "--rclone-remote",
        "fixture:bucket",
    ];
    let mount_only = fixture.run(
        &[
            "sweep",
            "--aged-caches",
            "--plan",
            plan,
            "--execute",
            "--force",
        ],
        12,
    );
    assert!(String::from_utf8_lossy(&mount_only.stderr).contains("desktop mount"));
    assert!(original.is_file());
    for failure in ["local-backend", "interrupt", "bad-readback"] {
        let toggle = fixture.0.join(failure);
        fs::write(&toggle, b"").unwrap();
        fixture.run(&apply, 12);
        assert_eq!(
            fs::read(&original).unwrap(),
            b"recover from fixture transport"
        );
        fs::remove_file(toggle).unwrap();
        for object in fs::read_dir(&remote).unwrap() {
            fs::remove_file(object.unwrap().path()).unwrap();
        }
    }
    let success = fixture.run(&apply, 0);
    assert!(stdout(&success).contains("Verified archive and recovery record"));
    assert!(!original.exists());
    let ids = fixture.archives(&remote);
    assert_eq!(ids.len(), 1);
    let id = &ids[0];
    let archive = remote.join(id);
    let original_backup = fs::read(&archive).unwrap();
    fs::remove_dir_all(fixture.home()).unwrap();
    fs::create_dir(fixture.home()).unwrap();
    assert!(!fixture.trash().exists() && !fixture.ledger().exists());
    fs::write(&archive, b"incomplete download").unwrap();
    fixture.run(
        &["restore", "--backup-dir", remote.to_str().unwrap(), id],
        12,
    );
    assert!(!original.exists());
    fs::write(&archive, original_backup).unwrap();
    fixture.run(
        &["restore", "--backup-dir", remote.to_str().unwrap(), id],
        0,
    );
    assert_eq!(
        fs::read(original).unwrap(),
        b"recover from fixture transport"
    );
    assert!(fixture.ledger().is_file() && archive.is_file());
}

#[test]
fn incomplete_plan_and_corrupt_ignore_fail_closed_even_with_force() {
    let fixture = Fixture::new();
    let original = fixture.put("Library/Caches/fixture/thumbnails/old.bin", b"keep", true);
    fixture.run(
        &[
            "sweep",
            "--aged-caches",
            "--execute",
            "--force",
            "--no-backup",
        ],
        12,
    );
    let plan_path = fixture.plan("incomplete.plan");
    let plan = plan_path.to_str().unwrap();
    fixture.run(&["sweep", "--aged-caches", "--plan", plan], 0);
    let text = fs::read_to_string(&plan_path).unwrap();
    fs::write(&plan_path, text.strip_suffix("TGC-PLAN-END\n").unwrap()).unwrap();
    let apply = [
        "sweep",
        "--aged-caches",
        "--plan",
        plan,
        "--execute",
        "--no-backup",
        "--force",
    ];
    fixture.run(&apply, 12);
    assert!(original.is_file() && !fixture.trash().exists());
    fs::write(&plan_path, text).unwrap();
    fixture.put("Library/Application Support/tgc/ignore.dat", &[0xff], false);
    fixture.run(&apply, 12);
    assert!(original.is_file() && !fixture.trash().exists());
}

#[test]
fn file_changed_during_verified_backup_is_retained() {
    let fixture = Fixture::new();
    let remote = fixture.transport();
    let original = fixture.put(
        "Library/Caches/fixture/thumbnails/old.bin",
        b"reviewed bytes",
        true,
    );
    let plan = fixture.plan("review.plan");
    let plan = plan.to_str().unwrap();
    fixture.run(&["sweep", "--aged-caches", "--plan", plan], 0);
    fs::write(
        fixture.0.join("change-during-readback"),
        original.as_os_str().as_encoded_bytes(),
    )
    .unwrap();
    let output = fixture.run(
        &[
            "sweep",
            "--aged-caches",
            "--plan",
            plan,
            "--execute",
            "--rclone-remote",
            "fixture:bucket",
        ],
        8,
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("source retained"));
    assert_eq!(fs::read(original).unwrap(), b"updated during backup");
    assert_eq!(fixture.archives(&remote).len(), 1);
    assert_eq!(fixture.archives(&fixture.trash()).len(), 1);
}
