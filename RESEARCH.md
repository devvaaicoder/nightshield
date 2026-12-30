# Research references and implementation decisions
Source: YesWeHack, 7 Bug Bounty tools every hunter needs in the age of AI,
2026-12-01. https://www.yeswehack.com/learn-bug-bounty/top-7-hacking-tools-ai

Seven established tools: Burp Suite, Caido, Subfinder, Nuclei, Ghidra, IDA,
Wireshark. Codex/Claude Code and MCP are associated AI workflows, not counted
among the seven. The v0.5 menu catalogs all seven and keeps the v0.4 adapters.

The user intends private, authorized web QA for multiple projects. Profiles
start empty. The framework implements explicit single-request HTTP checks,
offline evidence parsing and bounded local source scanning. GUI launch is
manual and targetless; no third-party active recon, autonomous execution,
intrusive exploit, or traffic capture adapter. No ARTEX code included.

Development-stage implementation: vendor binaries and export versions require
end-to-end validation after installing trusted tools. Hardening and expanded
compatibility testing are not asserted to be complete.
