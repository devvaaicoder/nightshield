# NightShield contributor guide (v0.9.0)

## Scope and architecture

NightShield is a defensive, owner-authorized audit/QA CLI. Its normal mission
workflow reviews local source, synthetic SQLite fixtures, sanitized exports,
artifact fingerprints and aggregate telemetry. The existing explicitly
authorized single HEAD check is separate. It is not an autonomous offensive
agent, and its external engines are not automatically executed.

- Entry point: `nightshield.py`; CLI/menu routing: `nightshield/cli.py`.
- Projects/environments: `projects.py`; plans/retest: `missions.py`,
  `mission_ui.py`.
- Inventory: `registry.py`; offline import: `importers.py`, `research.py`.
- Normalized ARTEX evidence: `artex_evidence.py`; this original adapter only
  accepts fixed aggregate counts, never starts upstream ARTEX.
- Evidence: `vault.py`; legacy local report storage: `storage.py`.
- Local SQL, PHP and resilience reviews: `projectsql.py`, `php_audit.py`,
  `resilience.py` respectively.
- Indonesian navigation: `ui_text.py`, `terminal_ui.py`.

## Workflow

1. Check the actual branch, current version and existing test baseline.
2. Make minimal, reviewable changes on a branch. Preserve CLI IDs, JSON
   contracts and scope enforcement. Discuss any schema migration explicitly.
3. Add synthetic tests for parsing, malformed input, data minimization,
   environment boundaries and regressions affected by the change.
4. Run `python3 -m unittest discover -s tests` and
   `python3 nightshield.py --version`. Smoke-test the affected CLI with
   temporary fixture files; no live targets, real accounts or credentials.
5. State what the tests cover, what remains unverified and update README.
   Merge after CI is green and authorized. Do not call an untested feature
   confirmed or a release artifact published when only the source is merged.

## Operational boundaries

Keep project environments separate. PROD checks are observations, not
exploit validation. Use local fixtures for behavior regression. Never
include customer data, payloads, credentials, raw requests/responses,
targets, user paths or untrusted arbitrary findings in evidence outputs.
Reject unknown fields and overly large inputs. Do not download, install,
execute or auto-update upstream security tools as a side effect of import,
and keep quarantined ARTEX candidates unavailable. No Docker socket,
production secrets or automatic outbound connections should be added to
perform offline review. Do not claim native ARTEX schema compatibility.

Preserve human review for severity and validation; aggregate reports are
unverified observations and can overlap. Use temporary files and verify
retention/permissions. Global retention and physical Termux/GUI support
remain unverified; see README for release scope.
