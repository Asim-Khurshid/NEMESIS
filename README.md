# NEMESIS

NEMESIS is a modular security assessment and penetration testing toolkit containing core scanning engines, target and finding data models, reconnaissance and vulnerability assessment modules, security utilities, and automated tests.

## Project Structure

- `core/` — Scanner orchestration, plugin system, module catalog, CVE lookup, AI-assisted analysis, risk scoring, and custom exceptions.
- `models/` — Data models for targets and findings.
- `modules/` — Reconnaissance, network mapping, port/service checks, directory enumeration, web crawling, technology detection, vulnerability scanning, Nuclei integration, payload handling, exploitation, and post-exploitation modules.
- `utils/` — Async helpers, HTTP scope validation, port scanning, process runner, resilience helpers, OpenAPI and secret auditing, security utilities, tool checks, and wordlist management.
- `tests/` — Unit and regression tests for core, module, and utility components.
