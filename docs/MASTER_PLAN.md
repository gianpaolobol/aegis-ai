# AEGIS AI V1.0 master plan
Status: development, not validated. Shared Rust core, OS adapters and optional self-hosted control plane. Personal, Professional, Enterprise profiles; optional Forgia integration.
| Phase | Deliverable | Acceptance |
|---|---|---|
| 0 | Governance, licenses, threat model | documented scope and review gates |
| 1 | Deterministic AI authorization | deny unknown actions; authenticated identity, scoped grants, expiry, transaction-bound approval, replay protection, budgets, revocation, kill switch; concurrency and persistence tests |
| 2 | Endpoint antivirus and EDR | benign fixtures, real OS integration, reversible quarantine, measured false positives |
| 3 | VPN, firewall, DNS, network and XDR | WireGuard integration, isolation, event correlation, recovery channel |
| 4 | Identity and vault | FIDO2/WebAuthn, secure recovery, short-lived tokens; no custom cryptography |
| 5 | AI gateway and MCP | guardrails, untrusted document separation, DLP, sandbox default no network, least privilege, human approval |
| 6 | Email/browser security | BEC, QR/URL, SPF/DKIM/DMARC, phishing, out-of-band identity checks; deepfake scores not proofs |
| 7 | Patch and supply chain | inventory, KEV priority, signed update, rollback, SBOM, provenance |
| 8 | Recovery | encrypted 3-2-1 backups, offline/immutable copy, restore exercises |
| 9 | Platform adapters | Windows, macOS, Linux, Android/AOSP without Google, GrapheneOS, LineageOS, /e/OS, CalyxOS, iodéOS, Volla OS, Fire OS, other forks, iOS/iPadOS, ChromeOS, BSD, mobile Linux, HarmonyOS subject to API and device validation |
| 10 | Release gates | platform capability matrix, independent review, benchmark p95 latency/CPU/RAM/battery/precision/recall, signed builds and no unresolved high/critical known findings |
Threat coverage: hostile agents, adaptive malware, ransomware, phishing, deepfake, automated vulnerability exploitation, prompt injection, data poisoning, token theft, exfiltration, MCP compromise, supply chain. Deterministic boundaries independent of AI; no automatic privilege escalation or counterattack. No forced root, Google services, invasive TLS interception or mandatory telemetry. Zero Trust, microsegmentation, reversible isolation and safe admin channel. Assess free components and license compatibility before distribution. Benchmark all competitors in COMPETITIVE_MATRIX.md; no unverified superiority claims.

## Cross-cutting modules
- WIFI-01–06: [Wi-Fi Security Auditor](WIFI_SECURITY_AUDITOR.md). Advisory-only metadata classification, local authorized password assessment, secure generation and guidance, user-approved profile changes and synthetic demos. No invasive wireless operations.
- ARFT: [Future technologies](FUTURE_TECHNOLOGIES.md). Crypto-agility and NHI architecture gates; confidential computing and PQC research and measured adoption.

- AAIS: [Adaptive Immune System](ADAPTIVE_IMMUNE_SYSTEM.md), offline learning and immutable authorization, [response governance](RESPONSE_GOVERNANCE.md). Design only.
- First release priority: [Windows alpha readiness](RELEASE_READINESS.md), followed by other platforms only after actual validation. No production protection claims.

- ALIS: [Learning Integrity Shield](LEARNING_INTEGRITY.md). Quarantine, provenance, drift, artifact and RAG integrity, independent release gates and rollback; design only.


## [Codex] Owner milestone decision — 2026-11-28
V0.1 Alpha provisionally accepted by owner for development progression only, not technical validation or distribution. Active V0.2 AV/antimalware/EDR/XDR; V0.3 network/VPN/firewall/DNS/Wi-Fi; V0.4 phishing/browser/email/account; V0.5 AI/MCP/API/OAuth; V0.6 AAIS; V0.7 ALIS/AGCE; V0.8 platform consolidation; V0.9 integration/benchmarks; V1.0 RC cumulative validation; V1.0 only after verified gates. Earlier Windows-alpha-first wording means distribution priority, not a blocker for independent lots. Full scope remains. No build merely for milestone labels. V0.1 client lab, trusted signature, licenses, native AV, independent review and exact candidate tests remain release gates.

## [Codex] Owner correction — cumulative V0.4 gate, 2026-11-28
Complete all V0.1–V0.4 functional requirements, then validate them on one consolidated candidate before operational V0.5 work. The earlier progression decision is superseded at this boundary. See [V0.4 acceptance matrix](V04_ACCEPTANCE.md). No scope reduction to diagnostics, no interim build per version, no physical/store gate waiver. Keep V0.5–V1.0 roadmap unchanged. Windows first; report each OS capability separately.
