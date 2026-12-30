# Claude contributor notes

Follow [AGENTS.md](AGENTS.md) as the repository-wide engineering guide.
This file describes a review workflow, not additional access or execution
permissions.

## Review checklist

- Read the existing command routing, schema, scope checks and relevant tests
  before proposing changes. Inspect only the files needed for the task.
- Preserve compatibility with the documented Python 3.9+ standard-library
  CLI and the Indonesian interactive menu.
- Treat report, archive and source input as untrusted data. Prefer exact
  allowlists, bounded reads, rejection of unexpected fields, and sanitized
  aggregate outputs.
- ARTEX evidence is the original local normalized schema; keep upstream
  binaries quarantined. Do not infer a validated vulnerability from counts.
- Use synthetic samples and standard-library unit tests. Report the test
  command, observed result and material limitations in the PR description.
- Coordinate concurrent work through separate branches and avoid changing
  unrelated files. Update README when commands, output or limitations change.

For source releases, verify displayed version and CI. Do not imply a
GitHub Release, image, deployment, physical-device run or third-party
compatibility unless independently verified.
