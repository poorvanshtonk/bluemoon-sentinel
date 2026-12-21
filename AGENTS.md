# AGENTS.md — Contributor & AI Agent Guidelines for BlueMoon Sentinel

## 1. Defensive Scope Guardrails
- **Never** add weaponized browser landing pages, crash PoCs aimed at exploitation, V8 sandbox-escape payloads, kernel pool-corruption exploits, shellcode, or process-injection utilities.
- All environment auditors and collectors must remain strictly **read-only**.

## 2. Epistemic & Citation Standards
- Never fabricate CVE descriptions, affected versions, patch commit SHAs, KB numbers, or test results.
- Preserve explicit distinctions between:
  - `A_PUBLIC_FACT` (vendor advisories, upstream Git commits, primary threat reports)
  - `B_REPRODUCED_OBSERVATION` (local read-only CLI outputs and deterministic test runs)
  - `C_TECHNICAL_INTERPRETATION` (architectural and heuristic inferences)
  - `D_UNVERIFIED_HYPOTHESIS` (unconfirmed details clearly labeled as unverified)
- Never claim a Windows host is vulnerable to `CVE-2026-85880` from an OS build number alone without verified cumulative update KB/UBR evidence.
- Never mark Windows-only PowerShell or Win32 scripts (`scripts/windows/`) as verified unless actually tested on an isolated Windows VM.

## 3. Engineering & Testing Standards
- Keep runtime code (`src/`) compatible with Python 3.11+ standard library only.
- Run **both** `python3 -m unittest discover -s tests -v` and `.venv/bin/pytest -v` after any code or rule modification.
- Keep `.venv/`, `reference/`, `docs/BlueMoon_Assignment.pdf`, and raw/unredacted logs excluded in `.gitignore`.
