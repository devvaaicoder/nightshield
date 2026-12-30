# NIGHTSHIELD 0.8 QA

Linux x86-64, Python 3.12.16. All 73 tests passed locally. The 65 SQL checks
include 15 ClubsNight, 16 Swink and 34 demo checks. Both pinned source files
matched locally. Negative tests cover changed bind order, changed SQL,
invalid statements, incorrect rows, missing files and mismatched scope.
CI runs offline snapshots only. No live service was exercised.

# NIGHTSHIELD 0.7 QA
Linux x86-64, local unittest discovery, 67 passed. Includes synthetic loopback
HTTP and TLS, fixture importers, archive replacement and skip accounting,
explicit target confirmation, hardlink exclusion, XML encoding and incomplete
report handling. SQL demo passed 34 checks. A simulated incorrect lookup
produces exit 2. Vendor launches use mocks. No physical Android, third-party
binary, live website or project database validation.
