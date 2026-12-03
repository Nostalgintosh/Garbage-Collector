<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./licenses/brief-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./licenses/brief-logo.svg">
    <img alt="BRIEF — Baseline Rights, Intent, and Explanation File" src="./licenses/brief-logo.svg" width="320">
  </picture>
</p>

> **SOURCE CODE DISCLOSURE NOTICE:**  
> You **CAN** use, modify, and integrate this code into private or commercial projects **without showing your source code**, as long as you keep the original copyright and license notices.

# BRIEF — Baseline Rights, Intent, & Explanation File
**Spec Version:** BRIEF-1.0  
**Project:** The Garbage Collector (tgc)  
**Copyright:** Copyright (c) 2026 Nostalgintosh  
**Available License Tracks:** `MIT` | `Apache-2.0`  
**SPDX Expression:** `MIT OR Apache-2.0`  
**Governing Legal Text:** See `/licenses/` directory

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
- **Your obligation:** Keep the original copyright and license notices (and document modified files + preserve `NOTICE` if using Apache 2.0).

---

## 3. License Track Comparison Matrix

| Obligation / Right | MIT (`MIT`) | Apache 2.0 (`Apache-2.0`) |
| :--- | :--- | :--- |
| **Commercial Use** | Permitted | Permitted |
| **Closed-Source Distribution** | Permitted | Permitted |
| **Explicit Patent Grant** | No (Implied at best) | **Yes** (Includes patent retaliation) |
| **State Changes Required** | No | **Yes** (Document modified files) |
| **Attribution / Notice** | Retain copyright & license | Retain copyright, license, & `NOTICE` |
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
  1. Preserve the `LICENSE` and any `NOTICE` text file in distributions.
  2. Add prominent notices to any files you modify, stating that you changed them.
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
* **Third-party code:** None. `tgc` uses only the Rust standard library (no external crates).
