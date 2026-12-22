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
**Release Version:** [`y2026.11 SV v0.2.8`](https://github.com/Nostalgintosh/Garbage-Collector/tree/v0.2.8)  
**Project:** The Garbage Collector (tgc)  
**Copyright:** Copyright (c) 2026 Nostalgintosh  
**Available License Tracks:** `MIT` | `Apache-2.0`  
**SPDX Expression:** `MIT OR Apache-2.0`  
**Governing Legal Text:** [License texts at the release commit](https://github.com/Nostalgintosh/Garbage-Collector/tree/89d87928e24e23ac83fa7a4adf023f808717a765/licenses)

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

### TRACK A: MIT License
* **Best for:** Teams wanting minimal friction and maximum flexibility.
* **What you must actually do:** Include the original copyright notice and the full MIT permission notice in all copies or substantial portions of the software.
* **What you do NOT get:** An explicit patent grant or trademark rights.

### TRACK B: Apache License 2.0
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

#### Daily-use sweep guard and Mdsegafire Shell inventory sync

- Reviewed the daily-use activity guard (`src/sweeper.rs`), Mdsegafire Shell safelist prefixes (`src/scanner.rs`), and read-only `tgc inventory [--format jsonl]` subcommand (`src/cli.rs`, `src/main.rs`) on branch `feat/daily-use-guard-mdsegafire-sync` (`b58f0af`) based on `9df91de`.
- All changes use original Rust code and the Rust standard library. The update adds no external crates, bundled tools, or third-party code or assets.
- The governing `MIT` and `Apache-2.0` license texts and Cargo `MIT OR Apache-2.0` license expression continue to apply.

### y2026.10 SV v0.2.7 (2026-12-21 Security & Reliability Bounty Pass)

- Reviewed the security and reliability fixes (`BH7-01`–`BH7-04`) across `src/sweeper.rs`, `src/cli.rs`, `src/roots.rs`, and `src/restore.rs` on branch `bounty/daily-2026-12-21` (BFS daily-use fail-closed traversal, CLI `--` and option-value validation, `~/Library/LaunchAgents` and dangling `Info.plist` symlink detection, and `manifest.dat` trailing-space preservation).
- All fixes and regression tests use original pure Rust `std` code; `Cargo.toml` continues to declare zero external crates (`MIT OR Apache-2.0`), no third-party assets or copyleft material were added, and the governing `MIT` and `Apache-2.0` license texts continue to apply.

### y2026.11 SV v0.2.8 (2026-12-22 Security & Reliability Bounty Pass)

- Reviewed `BH8-01` (`src/sweeper.rs` `inspect_activity_bfs` `PermissionDenied` fail-closed handling on `symlink_metadata`/directory entry errors) and `BH8-02` (`src/main.rs` + `src/ledger.rs` `expand_tilde` reuse in `render_inventory_lines`) on branch `bounty/daily-2026-12-22`.
- All fixes and regression tests use original pure Rust `std` code; `Cargo.toml` continues to declare zero external crates (`MIT OR Apache-2.0`), no third-party assets or copyleft material were added, and the governing `MIT` and `Apache-2.0` license texts continue to apply.
