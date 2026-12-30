# Codex contributor notes

Read [AGENTS.md](AGENTS.md) before changes, and use [README.md](README.md)
as the user-facing contract.

## Implementation and verification

- Work against the actual checkout or a dedicated feature branch; keep
  unrelated edits and owner evidence intact.
- Prefer small Python modules, no added dependencies for offline JSON
  processing, and stable CLI IDs. Existing mission policy applies in all
  environments; never bypass it in a new adapter.
- Add tests to `tests/` for supported and rejected synthetic inputs,
  duplicate/unknown fields, count bounds and vault sanitization.
- Run `python3 -m unittest discover -s tests` and
  `python3 nightshield.py --version`; use temporary local data for CLI
  smoke tests. If a check cannot run, report it explicitly.
- The evidence adapter reads only operator-normalized aggregate counts;
  no upstream ARTEX executable, agent or native export support. Do not
  attach a network or worker to the local importer.
- Include the branch, commit, CI status, change summary and unresolved
  limits in the handoff. Update the README and version only to describe
  shipped and tested scope. Never silently change a live deployment.

A successful source CI does not verify real accounts, production systems,
Termux hardware, external GUI apps, Docker images or upstream tool safety.
