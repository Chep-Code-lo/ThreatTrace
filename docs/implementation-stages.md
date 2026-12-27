# Completing ThreatTrace

The initial offline MVP is preserved. The remaining implementation extends the existing modular monolith with domain modules rather than replacing its ingestion, database, or UI architecture.

1. Security: versioned deterministic rules, fixtures, alert lifecycle, IOC extraction and provenance, watchlists and analysis jobs. Migration 002 extends the persistent model. Newly committed event IDs enter offline detection and extraction; optional AI never participates in this pipeline.
2. Cases: investigations, original artifact relationships, analyst notes, correlation hypotheses, timelines, graphs, managed evidence copies, SHA-256 verification and custody. Migration 003 records these relationships and audit history. Native file grants remain the sole path into evidence import.
3. Intelligence and reporting: local versioned ATT&CK data, local feeds and optional provider/AI adapters, scoped reports in PDF/HTML/JSON/CSV/Markdown. External operations require explicit consent for the selected outgoing data. Reports escape untrusted content and include references and limitations.
4. Hardening: coherent migrations, database snapshot backup/restore, expanded native workflows, performance checks, packaging, platform checks, documentation and an explicit release checklist.

The extension commands are separated into security, cases and intelligence host modules. All heavy services use background workers and bounded inputs/results. Model/command contracts are reviewed alongside frontend integration. Each milestone is validated before proceeding; unavailable platform prerequisites and external provider testing are recorded as limitations rather than claimed as successful checks.
