# Contributing & Research Standards

## 1. Defensive Research Scope
- Do not submit weaponized browser landing pages, V8 sandbox-escape payloads, kernel pool-corruption exploits, shellcode, or process-injection utilities.
- Keep all environment inspection scripts and collectors strictly read-only.

## 2. Evidentiary & Citation Standards
- Anchor every CVE description, version threshold, commit SHA, and KB reference to verifiable primary vendor advisories or upstream repositories.
- Maintain explicit evidence classifications (`A`: Directly verified evidence, `B`: Independently corroborated evidence, `C`: Technical inference, `D`: Unverified hypothesis).
- Never infer `CVE-2026-85880` vulnerability from a Windows major OS build number alone without verified cumulative update KB or UBR data.
- Keep Windows-only PowerShell collectors (`scripts/windows/`) clearly separated from macOS/Linux-verified offline Python modules unless tested on an isolated Windows lab VM.

## 3. Code & Test Requirements
- Keep runtime modules (`src/`) compatible with the Python 3.11+ standard library.
- Verify all changes with both `python3 -m unittest discover -s tests -v` and `./.venv/bin/pytest -v`.
- Exclude local virtual environments, private logs, nested reference repositories, and confidential materials via `.gitignore`.
