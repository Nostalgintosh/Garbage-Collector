# The Garbage Collector (`tgc`)

**Local release candidate `y2026.9 SV v1.0.0-rc.2`**

TGC shows what space an application cache uses and which macOS cache files are eligible for reversible cleanup. The terminal image shows the release binary's output from a disposable home containing one old file and one newer file.

![Aged-cache preview selects one 16-byte file last modified at least 365 days ago.](docs/images/aged-cache-preview.png)

```text
$ tgc --no-color sweep --aged-caches
Would archive ~/Library/Caches/example-app/thumbnails/stale.bin (16 B) — last modified at least 365 days ago.
1 eligible cache file(s), 16 logical bytes.
```

## Start with a read-only report

Build with Rust 1.89 or newer and run the binary from the checkout. Replace `example-app` with the application directory name as it appears on disk.

```sh
cargo build --release --locked
./target/release/tgc cache-preview example-app
```

| Platform | Report location | Available operations |
| --- | --- | --- |
| macOS | `~/Library/Caches/<app>` | Cache measurement, Library reports, cache sweep, restore and purge |
| Linux | `$XDG_CACHE_HOME/<app>` or `~/.cache/<app>` | Read-only cache measurement |
| Windows | `%LOCALAPPDATA%\<app>\Cache` | Read-only cache measurement using `tgc.exe` |

Measurements count logical file bytes. They skip symlinks, Windows reparse points and nested Unix filesystems. On macOS, run bare `tgc` in an interactive terminal to open Library Check, Ledger Status, Protected Rules and Aged Caches. Press **1–4** to select a report, **↑/↓** or **k/j** to scroll, **Page Up/Down** to page, **B** to go back and **Q** to quit. The same read-only Library and ledger information is available through `tgc check` and `tgc status`. Application Support, Preferences, Containers and the other scanned Library categories outside Caches are report-only for cleanup.

## Review and archive old macOS cache files

Open **4 Aged caches (dry run)** in the terminal menu, or run `tgc sweep --aged-caches`. The preview selects regular files last modified at least 365 days ago from recognized folders in `~/Library/Caches`.

- Microsoft Edge, Chrome, Chromium and Brave disk, code and GPU caches in their standard cache roots, including the `Default` and numbered `Profile N` layouts.
- Edge network and Foundation cache data, Visual Studio Code Foundation cache data, and app-specific `thumbnails` caches.

Newer files in the same folder stay in place. TGC skips symlinks, application bundles, browser profile data such as histories, bookmarks and site storage, Visual Studio Code settings and extensions, and paths protected by the ledger or ignore file.

To keep a path, pin the file or its containing directory before applying a preview. Quote a path beginning with `~/` so TGC can expand it.

```sh
tgc protect "~/Library/Caches/example-app/thumbnails/stale.bin"
tgc protect --list
```

Save the exact eligible paths to a new plan before applying. This preview writes only the plan file. Use a new filename when reviewing again.

```sh
tgc sweep --aged-caches --plan ./reviewed-caches.plan
tgc sweep --aged-caches --plan ./reviewed-caches.plan --execute --rclone-remote gdrive:tgc_backups
```

Apply considers only the saved paths. It rechecks the file and its directory chain and reports files that changed, opened or became protected. The normal limit is 15 items or 2 GiB. `--force` lifts that limit. Age, protection, reviewed paths and backup requirements still apply.

The existing orphan workflow uses `tgc check --execute` to record candidates, `tgc status` to review the ledger, and `tgc sweep` to preview expired cache entries. Its 30-day wait starts when a missing owner is first recorded. Legacy sweep can archive a whole ownerless cache directory. Use the aged-cache option when you want to keep newer files within a directory. The bundled launchd example runs only the tracking check.

## Restore and retain backups

Each sweep writes a local archive and recovery record to `~/.tgc_trash`. Direct cloud backup requires a configured [Google Drive rclone remote](https://rclone.org/drive/) of type `drive`. TGC uploads the archive and its `.tgc-recovery` record and reads both back through rclone before removing the source. The Google Drive desktop mount can serve a local cached copy, so a readable mount does not satisfy this check. The recovery record identifies the original path relative to home and stores the archive length and SHA-256. Both files should stay together.

Use `--no-backup` to opt into local-only recovery. Local archives become eligible for explicit purge after seven days. `tgc purge` previews that operation. `tgc purge --execute` permanently removes eligible local copies, and adding `--force` skips the wait. TGC leaves remote retention to your Drive account.

```sh
tgc restore --list
tgc restore '<exact-archive-id>'
```

Use the exact ID shown in the listing or in the sweep output, including the `.tar.gz` suffix. A unique legacy query still works. When a query matches several archives, TGC prints the IDs and waits for an explicit selection. Restore refuses to overwrite an existing destination and protects the restored path in the ledger.

If local TGC state and archives are gone, download both members of the backup pair from your remote into the same directory. Restore to the same relative path under the current macOS home.

```sh
tgc restore --backup-dir ./downloaded-pair '<exact-archive-id>'
```

Older local archives still use their `manifest.dat` paths. A legacy backup with only a tar archive lacks TGC’s independent path record. When migrating legacy archives, preserve the matching local manifest.

## Build, design and license

The binary uses the Rust standard library and system tools. The optional [macOS installer](scripts/install.sh) signs it and installs it in `~/.local/bin`. For local testing, run directly from `target/release`.

[Technical specification](SPEC.md) · [Design notes](docs/design-discussion.md) · [Changelog and release policy](CHANGELOG.md)

Choose either [MIT](licenses/MIT.txt) or [Apache 2.0](licenses/APACHE-2.0.txt). [BRIEF](BRIEF.md) records license obligations and code provenance.
