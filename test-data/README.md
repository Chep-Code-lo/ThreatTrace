# Labeled demonstration fixtures

These files contain synthetic demonstration logs, never production statistics. They are imported only through explicit user selection. IP addresses use documentation ranges; names and commands are illustrative and are never executed. `malformed.jsonl` demonstrates partial failure reporting. Oversized and large cancellation fixtures are generated inside Rust tests rather than committed as large files.

## Binary Windows Event Log

`sample-events.evtx` is an original, synthetic, redistributable MIT-licensed test fixture generated with `node scripts/generate-evtx-fixture.mjs` from this repository. No Windows log, personal identifier, credential, PE resource or external dataset is used. The script writes a 4,096-byte EVTX header and one 65,536-byte chunk with checksums, a shared BinXML template, UTF-16 strings and typed substitutions. Windows Event Log Reader independently rendered all seven frames on Windows 11.

The first two records intentionally have identical message text. The first Windows EventRecordID is 9007199254740993, EventID is 4104 and the first event time is 2026-01-01T00:00:00.1234567Z. The record header write time is different. Levels are 2, 1, 3, 0, 4, 5 and 17. Text mentioning a command-line switch is inert detection test data.

SHA-256 is `e8271a8f0502537ad1986957a0aaa3ade44faf26b3269f5f025a07f7b5427e51`. Tests mutate copies in temporary directories to exercise damage, truncation, expansion, cancellation and source changes.

`sample-feed.csv` is synthetic local intelligence test data. It uses the reserved .test namespace and TEST-NET-2. It intentionally includes an existing domain, a duplicate IP, an invalid address and untrusted feed assertions. It must never be auto-imported.
