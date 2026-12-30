# Security and private use
NIGHTSHIELD is a private defensive audit/QA toolkit. Configure only authorized
projects and use designated test accounts. Do not commit real credentials,
request/response captures, customer data, raw scanner output, or quarantined
third-party archives. Target profiles are empty by default and created locally.
The project does not claim that an archive or an approved executable is safe
merely because its hash matches. External tools are a separate trust boundary.
No automatic installation, active exploit runner, network capture, autonomous
attack, or production target scanning is performed by third-party adapters.
Run the test suite before release:
```bash
python3 -m unittest discover -v
```
Report suspicious behavior privately to the repository owner; preserve sanitized
evidence and do not upload secrets.
