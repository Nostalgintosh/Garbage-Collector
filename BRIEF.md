<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./licenses/brief-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./licenses/brief-logo.svg">
    <img alt="BRIEF — Baseline Rights, Intent, and Explanation File" src="./licenses/brief-logo.svg" width="320">
  </picture>
</p>

> **SOURCE CODE DISCLOSURE NOTICE:**  
> TGC is available under your choice of MIT or Apache 2.0. Both permit private and commercial use and closed-source distribution, subject to the terms of the chosen license.

# BRIEF — Baseline Rights, Intent, & Explanation File
**Candidate version** `y2026.9 SV v1.0.0-rc.2`<br>
**Project:** The Garbage Collector (tgc)  
**Copyright:** Copyright (c) 2026 Nostalgintosh  
**Available License Tracks:** `MIT` | `Apache-2.0`  
**SPDX Expression:** `MIT OR Apache-2.0`  
**Governing Legal Text:** [MIT](licenses/MIT.txt) and [Apache 2.0](licenses/APACHE-2.0.txt)

---

## 1. Purpose of This File
This repository is dual-licensed under permissive licenses (`MIT` and `Apache-2.0`). Before integrating this code into commercial, internal, or distributed software, adopting teams are expected to review the obligations of the specific license track they intend to use.

> **Legal Notice:** This `BRIEF.md` file is a plain-English compliance summary and does not replace or modify the legal text of the underlying OSI-approved licenses. It is non-binding. In the event of a conflict, the official license text in `/licenses/` governs.

---

## 2. Proprietary & Public Use Breakdown

Both available tracks are **permissive**—there is no copyleft or source-code disclosure requirement:

### 🔒 Can Be Made Proprietary (Permissive Tracks: `MIT`, `Apache-2.0`)
- You **can** use, modify, and integrate this code into closed-source, private, or commercial products.
- You **do not** have to release or share your own source code.
- Retain the notices required by the chosen license. Apache 2.0 also requires change notices on modified files when distributing and preservation of applicable upstream `NOTICE` attributions when supplied.

---

## 3. License Track Comparison Matrix

| Obligation / Right | MIT (`MIT`) | Apache 2.0 (`Apache-2.0`) |
| :--- | :--- | :--- |
| **Commercial Use** | Permitted | Permitted |
| **Closed-Source Distribution** | Permitted | Permitted |
| **Explicit Patent Grant** | No express grant | **Yes** (Includes patent retaliation) |
| **State Changes Required** | No | **Yes** (Document modified files) |
| **Attribution / Notice** | Retain copyright & license | Provide the license and retain applicable notices, including `NOTICE` attributions when supplied |
| **Liability / Warranty** | None (As-Is) | None (As-Is) |

---

## 4. Track-Specific Breakdown ("The Fine Print")

### Track A: MIT License
* **Best for:** Teams wanting minimal friction and maximum flexibility.
* **What you must actually do:** Include the original copyright notice and the full MIT permission notice in all copies or substantial portions of the software.
* **What you do NOT get:** An explicit patent grant or trademark rights.

### Track B: Apache License 2.0
* **Best for:** Enterprise teams requiring explicit patent protection.
* **What you must actually do:**
  1. Give recipients a copy of Apache 2.0 and retain applicable copyright, patent, trademark, and attribution notices in distributed derivative source.
  2. When distributing modified files, mark them prominently as changed.
  3. If the work includes a `NOTICE` file, carry forward its applicable attributions in one of the locations allowed by Section 4(d).
* **Watch out for:** The patent termination clause—if you sue any entity alleging this project infringes a patent, your patent licenses under Apache 2.0 for this project terminate as of the date that lawsuit is filed.
* **What you do NOT get:** Trademark rights (Section 6); the project's name and marks are not licensed.

---

## 5. Internal Adoption Declaration

Adopting teams may copy this block into their own records to document which track they chose. It is a record-keeping aid, not a contract with the copyright holder.

```text
Project adopted:        The Garbage Collector (tgc)
Source / version:       ____________________________ (commit or release)
License track chosen:   [ ] MIT   [ ] Apache-2.0
Intended use:           [ ] Internal only
                        [ ] Distributed, closed-source
                        [ ] Distributed, open-source
Notices retained:       [ ] Copyright and license text kept with all copies
Modified files marked:  [ ] Yes   [ ] Not applicable (MIT, or unmodified)
Reviewed by / date:     ____________________________
```

---

## 6. Project-Specific Notes

* **Earlier releases:** Versions published before this file was added were released under Apache-2.0 alone. Copies of those versions remain available under the terms they were released with.
* **Previous `LICENSE` file:** The earlier root `LICENSE` contained a reworded copy of the Apache License (Sections 4, 7 and 9 differed from the official text). It has been replaced by the official, unmodified text in `licenses/APACHE-2.0.txt`.
* **Dependencies:** Cargo declares no external crates. TGC uses Rust's standard library and invokes platform tools or optional user-installed tools as separate processes.
* **Copyleft status:** The project's license expression is `MIT OR Apache-2.0`. Businesses can use TGC internally or distribute it in a closed-source product under either track, subject to that track's terms. The reviewed patch introduced no GPL or other copyleft code.

## 7. License and Provenance Review

### y2026.2 SV v0.2.0

- Reviewed the signed installer, sweep skip reporting, mounted backup verification, and restore-manifest changes through commit `b4ddf8e`.
- The skip-reporting behavior was informed by an MIT-licensed project. The implementation uses TGC's existing Rust diagnostics and imports no upstream source. [Sweep](https://github.com/Alyetama/Sweep)
- AppCleaner, Mole, and Pearcleaner were feature comparisons. No code or assets from those projects entered the patch. [AppCleaner](https://github.com/popyapp/app_cleaner) · [Mole license](https://github.com/tw93/Mole/blob/main/LICENSE) · [Pearcleaner license](https://github.com/alienator88/Pearcleaner#license)
- The repository license and Cargo metadata agree on both tracks. The license summary was checked against the published texts. [MIT](https://opensource.org/license/mit) · [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)

#### Cross-platform cache preview

- The cache preview and test use original Rust code and the standard library. The patch adds no external Rust crates or bundled tools.
- Native CI uses GitHub's MIT-licensed checkout action pinned to a source revision. It runs during testing and is separate from the TGC binary. [Checkout license](https://github.com/actions/checkout/blob/11d5960a326750d5838078e36cf38b85af677262/LICENSE)

#### Design discussion notes

- The [design discussion](docs/design-discussion.md) is an original summary of TGC's behavior, validation, platform scope, and release conventions. The documentation update adds no external code, assets, dependencies, or tools.

The release version update introduces no new dependencies, tools, or third-party material. The governing license texts and Cargo license expression continue to declare the choice of MIT or Apache 2.0.

### Terminal interface update based on y2026.2 SV v0.2.0

- Reviewed the macOS terminal interface, interactive launch condition, and read-only command routing against the existing CLI entry point.
- The interface uses original Rust code, the Rust standard library, and the macOS system `stty` command. It adds no external crates, bundled tools, or imported assets.
- The governing MIT and Apache 2.0 texts and the Cargo license expression continue to apply.

#### Framed console and long listings

- Reviewed the display, keyboard shortcuts, and color fallback against the macOS TUI implementation at `5ea94e9`.
- The layout and palette use original Rust code and terminal control sequences. The update adds no dependencies, bundled tools, or imported code or artwork.
- The governing MIT and Apache 2.0 texts and Cargo license expression continue to apply.

- The three listings display structured scan, ledger, and ignore-file data. Library Check uses the existing structured scan results and macOS system calls to resolve account names and format modification times. The dry run shares the CLI's ownership checks, reconciliation, and safety gates.

### y2026.7 SV v0.2.5

#### Daily bounty security & reliability hardening (2026-12-11)

- Reviewed `TGC-BACKUP` (`src/backup.rs`), `TGC-SCANNER` (`src/scanner.rs`), `TGC-LEDGER` (`src/ledger.rs`), `TGC-SWEEPER` (`src/sweeper.rs`), and `TGC-CLI` (`src/cli.rs`), along with regression tests on branch `bounty/daily-2026-12-11` (documented in [`docs/audits/2026-12-11-bounty-report.md`](docs/audits/2026-12-11-bounty-report.md)).
- The update uses original Rust code and the Rust standard library only, invoking existing macOS platform utilities (`/usr/bin/tar`, `/usr/sbin/lsof`, `/usr/bin/plutil`, `/bin/stty`). Zero external crates, bundled tools, or third-party assets were added.
- The governing `MIT` and `Apache-2.0` license texts in `/licenses/` and the `MIT OR Apache-2.0` Cargo license expression continue to apply without modification.

### y2026.8 SV v1.0.0-rc.1

- Reviewed the merged project changes from `312c747`, `bf613b5`, `d55d3b5`, `62bdcd7` and `9b896eb` against base `a59953a`. These are project-authored branches. Their commit history and reports remain in the repository. The 365-day selector builds on the project’s existing local prototype. [Bounty reports](docs/audits)
- Reviewed the saved preview, file and directory confinement, restore workspace, independent recovery record, direct Drive readback, and fixture-only tests and console capture. These changes use project-authored Rust, shell fixture code and the standard library. The package adds zero external crates, bundled executables or imported assets.
- macOS provides `tar`, `lsof` and `shasum` as separate tools. Cloud-backed cleanup still invokes user-installed rclone as a separate process. The review consulted its command contract and copied no source or other materials. [rclone license](https://rclone.org/licence/)
- Reviewed the Cargo package metadata, root notice and both governing texts. The MIT track retains the copyright and permission notices. The Apache-2.0 track retains the license and applicable notices and requires marking modified files in distributed derivatives. The governing license files are unchanged. [OSI MIT text](https://opensource.org/license/mit) · [Apache 2.0 text](https://www.apache.org/licenses/LICENSE-2.0)

#### README terminal image

- The project-authored PNG renders the exact preview output from the `7f6f98d` release binary using synthetic data in a disposable home. The README retains the text transcript. The image was rendered with macOS AppKit and its system fonts. The commit includes only the generated PNG and documentation changes. The existing MIT or Apache-2.0 terms apply. [Terminal image](docs/images/aged-cache-preview.png)

### y2026.9 SV v1.0.0-rc.2

- Reviewed the macOS cache allowlist, per-file age eligibility, terminal preview, and guarded file archival against candidate commit `d8a85b9`. The implementation and disposable fixtures use project-authored Rust, the standard library, and existing macOS interfaces. The update adds zero external crates, bundled tools, or imported assets. Chromium's documentation informed the macOS cache layout. [Chromium user data directory](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/user_data_dir.md)
- Reviewed the Cargo license expression, root notice, and governing MIT and Apache 2.0 texts. The project remains available under either license.
