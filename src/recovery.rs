use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

const HEADER: &str = "TGC-RECOVERY V1";
pub const MAX_RECORD: u64 = 32 * 1024;

pub struct Recovery {
    pub name: String,
    pub relative: PathBuf,
    bytes: u64,
    sha256: String,
    drive: bool,
}

impl Recovery {
    pub fn new(archive: &Path, relative: &Path, drive: bool) -> io::Result<Self> {
        let name = archive
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(invalid)?;
        if !valid_archive_name(name) || !valid_relative(relative) {
            return Err(invalid());
        }
        let file = regular_file(archive)?;
        let bytes = file.metadata()?.len();
        if bytes == 0 {
            return Err(invalid());
        }
        Ok(Self {
            name: name.to_owned(),
            relative: relative.to_owned(),
            bytes,
            sha256: sha256(file)?,
            drive,
        })
    }

    pub fn write(&self, dir: &Path) -> io::Result<PathBuf> {
        let path = record_path(dir, &self.name);
        let mut file = private_new_file(&path)?;
        let result = (|| {
            writeln!(file, "{HEADER}")?;
            writeln!(file, "{}", self.name)?;
            writeln!(file, "{}", self.bytes)?;
            writeln!(file, "{}", self.sha256)?;
            writeln!(file, "{}", if self.drive { "drive-api" } else { "local" })?;
            writeln!(file, "{}", self.relative.display())?;
            file.sync_all()
        })();
        if let Err(err) = result {
            let _ = fs::remove_file(&path);
            return Err(err);
        }
        Ok(path)
    }

    pub fn read(dir: &Path, name: &str) -> io::Result<Self> {
        if !valid_archive_name(name) {
            return Err(invalid());
        }
        let file = regular_file(&record_path(dir, name))?;
        let mut text = String::new();
        file.take(MAX_RECORD + 1).read_to_string(&mut text)?;
        if text.len() as u64 > MAX_RECORD || !text.ends_with('\n') {
            return Err(invalid());
        }
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) || lines.next() != Some(name) {
            return Err(invalid());
        }
        let bytes = lines
            .next()
            .and_then(crate::ledger::parse_ascii_u64)
            .filter(|n| *n > 0)
            .ok_or_else(invalid)?;
        let sha256 = lines
            .next()
            .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(invalid)?;
        let drive = match lines.next() {
            Some("drive-api") => true,
            Some("local") => false,
            _ => return Err(invalid()),
        };
        let relative = Path::new(lines.next().ok_or_else(invalid)?);
        if lines.next().is_some() || !valid_relative(relative) {
            return Err(invalid());
        }
        Ok(Self {
            name: name.to_owned(),
            relative: relative.to_owned(),
            bytes,
            sha256: sha256.to_owned(),
            drive,
        })
    }

    pub fn verify(&self, archive: &Path) -> io::Result<()> {
        let file = regular_file(archive)?;
        if file.metadata()?.len() != self.bytes || sha256(file)? != self.sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "archive fails recovery size or SHA-256 check",
            ));
        }
        Ok(())
    }
}

pub fn record_path(dir: &Path, archive_name: &str) -> PathBuf {
    dir.join(format!("{archive_name}.tgc-recovery"))
}

pub fn valid_archive_name(name: &str) -> bool {
    name.ends_with(".tar.gz")
        && !name.contains(['/', '\\', '|'])
        && !name.chars().any(char::is_control)
        && Path::new(name)
            .components()
            .eq([Component::Normal(name.as_ref())])
}

fn valid_relative(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|value| !value.chars().any(char::is_control))
        && path.components().count() >= 3
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
        && path.starts_with("Library")
}

fn sha256(file: File) -> io::Result<String> {
    let output = Command::new("/usr/bin/shasum")
        .args(["-a", "256"])
        .stdin(Stdio::from(file))
        .output()?;
    let digest = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|stdout| stdout.split_ascii_whitespace().next())
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
    match digest {
        Some(digest) if output.status.success() => Ok(digest.to_owned()),
        _ => Err(io::Error::other(
            "could not compute SHA-256 with /usr/bin/shasum",
        )),
    }
}

pub fn regular_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK. A swapped-in FIFO must not block the process.
        opts.custom_flags(0x100 | 0x4);
    }
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(invalid());
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    Ok(file)
}

pub fn private_new_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

pub fn private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    fs::create_dir(path)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid recovery file, name or path",
    )
}

/// Open a directory which is already expressed under a canonical root.
pub fn canonical_dir_handle(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_DIRECTORY: i32 = 0x00100000;
        const O_NOFOLLOW_ANY: i32 = 0x20000000;
        opts.custom_flags(O_DIRECTORY | O_NOFOLLOW_ANY);
    }
    let dir = opts.open(path)?;
    if !dir.metadata()?.is_dir() {
        return Err(io::Error::other("expected a directory"));
    }
    Ok(dir)
}

pub fn same_directory_at(dir: &File, path: &Path) -> io::Result<bool> {
    let current = canonical_dir_handle(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let previously_opened = dir.metadata()?;
        let current = current.metadata()?;
        Ok(previously_opened.dev() == current.dev() && previously_opened.ino() == current.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = (current, dir);
        Ok(false)
    }
}
