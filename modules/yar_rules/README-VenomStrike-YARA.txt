VenomStrike - Third-party YARA rule collections
=============================================
Prepared: 2026-12-17

Extract the contents directly into modules/yar_rules/.
There are 53 rule files, containing 768 rule declarations in total.
This package contains rule source text and accompanying documentation only.
It does not include malware samples or executable files.

The DFIR Report
---------------
Upstream: https://github.com/The-DFIR-Report/Yara-Rules
Revision: 9034e24193b38aad1fbc0912ace3683eb5728a92
License: GPL-3.0 (see LICENSE-DFIR.txt)
Included: 52 individual case rule files (232 rules).
The rule contents are unchanged; filenames have the prefix dfir_.
The upstream index.yar is intentionally omitted: it only references
relative subdirectories. The Cobalt Strike compilation is also omitted.
The original upstream README is included in README-DFIR.txt.
The upstream authors request contact for commercial or closed-source use.

DitekSHen
---------
Upstream: https://github.com/ditekshen/detection
Revision: e76c93dcdedff04076380ffc60ea54e45b313635
License: BSD-2-Clause (see LICENSE-DitekSHen.txt)
Included: yara/malware.yar (536 rules), renamed ditekshen.yar.
The upstream README is included in README-DitekSHen.txt.

Local modification (2026-12-17):
Two source rules share the identifier MALWARE_Win_Raccoon.
Only the second declaration was renamed to MALWARE_Win_Raccoon_2.
No rule conditions, strings or metadata were changed.

Attribution and redistribution
------------------------------
Keep both original license files, the upstream README files and this
notice with the rules when redistributing them. All original author
metadata and copyright notices are retained. The source licensing is
not replaced by VenomStrike's own project license.

SOURCES-YARA.txt lists the upstream repository, exact commit and path,
plus the SHA-256 of the original and packaged file for every upstream item.
Original files were checked against their upstream Git blob hashes.

Validation
----------
Archive integrity, rule declarations, include directives and duplicate
identifiers within each rule file were checked. YARA compilation was
not performed, because a YARA compiler was unavailable in the workspace.
Validate with the YARA version used by VenomStrike before publication.
A rule match is an indicator requiring analyst review, not conclusive
proof of malware.
