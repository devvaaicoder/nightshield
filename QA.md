# QA release receipt — v0.6.0
Linux x86_64, Python 3.12.16, tested December 30, 2026.
58 unittest cases passed (48 inherited, 10 new).
- npm lockfile, Go module and Python requirements inventory; dependency drift.
- Regular-file read, symlink/FIFO rejection, size cap.
- Scoped HAR filtering and regression comparison scope mismatch.
- GUI environment allowlist and no automatic target forwarding.
- Inherited loopback HTTP/TLS, quarantine and external report tests passed.
External process adapters remain simulated in tests; no vendor binary
installed/started, no actual production web request, no physical Android test.
No CVE service call and no claim of complete SBOM or malware clearance.
