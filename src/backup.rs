//! Direct Google Drive backup for sweeps that require an off-host copy.
//! The desktop mount is used only to explain why local cache visibility cannot verify a backup.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::recovery::regular_file;

pub fn require_drive<'a>(home: &Path, remote: Option<&'a str>) -> io::Result<&'a str> {
    let Some(remote) = remote else {
        let mount = if find_macos_gdrive_mount(home).is_some() {
            "A Google Drive desktop mount is visible. Its local cache cannot confirm an off-host copy. "
        } else {
            ""
        };
        return Err(io::Error::other(format!(
            "{mount}Configure a direct Google Drive rclone remote with --rclone-remote, or explicitly choose --no-backup."
        )));
    };
    let Some((name, folder)) = remote.split_once(':') else {
        return Err(io::Error::other(
            "expected a named Google Drive remote, for example gdrive:tgc_backups",
        ));
    };
    if name.is_empty()
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || folder.chars().any(char::is_control)
        || folder.contains([':', '\\'])
        || folder.split('/').any(|part| part == "." || part == "..")
    {
        return Err(io::Error::other("invalid Google Drive remote or folder"));
    }
    let output = Command::new("rclone")
        .args(["listremotes", "--long"])
        .output()?;
    let direct_drive = output.status.success()
        && String::from_utf8_lossy(&output.stdout).lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.next().and_then(|field| field.strip_suffix(':')) == Some(name)
                && fields.next() == Some("drive")
        });
    if !direct_drive {
        return Err(io::Error::other(
            "rclone remote must use the direct Google Drive backend (type drive)",
        ));
    }
    Ok(remote)
}

pub fn upload_verified(archive: &Path, record: &Path, remote: &str) -> io::Result<()> {
    for path in [archive, record] {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("invalid backup file name"))?;
        let remote = remote.trim_end_matches('/');
        let separator = if remote.ends_with(':') { "" } else { "/" };
        let object = format!("{remote}{separator}{name}");
        let status = Command::new("rclone")
            .args(["copyto", "--immutable", "--checksum", "--"])
            .arg(path)
            .arg(&object)
            .status()?;
        if !status.success() {
            return Err(io::Error::other("rclone upload failed"));
        }
    }
    // Verify both after both uploads. A successful copy return alone proves neither object.
    for path in [archive, record] {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("invalid backup file name"))?;
        let remote = remote.trim_end_matches('/');
        let separator = if remote.ends_with(':') { "" } else { "/" };
        let object = format!("{remote}{separator}{name}");
        let file = regular_file(path)?;
        let limit = file.metadata()?.len().saturating_add(1).to_string();
        let mut child = Command::new("rclone")
            .args(["cat", "--count", &limit, "--", &object])
            .stdout(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().expect("piped rclone output");
        let matches = streams_equal(file, stdout);
        if !matches.as_ref().is_ok_and(|equal| *equal) {
            let _ = child.kill();
        }
        let status = child.wait()?;
        if !matches? || !status.success() {
            return Err(io::Error::other("Drive readback differs or was incomplete"));
        }
    }
    println!("Verified archive and recovery record by direct Google Drive readback.");
    Ok(())
}

fn streams_equal(left: impl Read, right: impl Read) -> io::Result<bool> {
    use std::io::{BufRead, BufReader};
    let mut left = BufReader::new(left);
    let mut right = BufReader::new(right);
    loop {
        let a = left.fill_buf()?;
        let b = right.fill_buf()?;
        let common = a.len().min(b.len());
        if a[..common] != b[..common] || (common == 0 && a.len() != b.len()) {
            return Ok(false);
        }
        if common == 0 {
            return Ok(true);
        }
        left.consume(common);
        right.consume(common);
    }
}

pub fn find_macos_gdrive_mount(home_dir: &Path) -> Option<PathBuf> {
    let cloud_dir = home_dir.join("Library").join("CloudStorage");
    let cloud_meta = fs::symlink_metadata(&cloud_dir).ok()?;
    if cloud_meta.file_type().is_symlink() || !cloud_meta.is_dir() {
        return None;
    }
    let entries = fs::read_dir(cloud_dir).ok()?;

    let mut mounts: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            let Ok(ft) = e.file_type() else {
                return false;
            };
            if ft.is_symlink() || !ft.is_dir() {
                return false;
            }
            if !e.file_name().to_string_lossy().starts_with("GoogleDrive-") {
                return false;
            }
            let my_drive = e.path().join("My Drive");
            fs::symlink_metadata(&my_drive).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        })
        .map(|e| e.path())
        .collect();
    mounts.sort();
    mounts.into_iter().next()
}
