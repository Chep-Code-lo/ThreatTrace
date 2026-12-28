# Dependency choices

Registry metadata was checked before installation on 2026-12-27. Cargo.lock and package-lock.json commit exact resolutions for repeatable builds.

- Tauri Rust 2.13.1, Tauri build 2.8.1, dialog 2.9.0, JavaScript API 2.13.0 and CLI 2.13.1 are stable Tauri 2 packages. Newer Tauri 3 alpha versions were excluded. The selected dialog package requires Rust 1.94, which sets the workspace minimum.
- rusqlite 0.44 uses bundled SQLite and FTS5 so persistence does not depend on the system SQLite build. The `functions` feature enables an offline, deterministic IPv4/IPv6 CIDR function implemented with the Rust standard library.
- Tokio and bounded blocking workers separate parsing and database operations from the desktop event loop. Rayon is deferred until measured CPU parallelism justifies its overhead; no unnecessary parallel processing dependency is installed.
- React 19, Router 7, Query 5, Virtual 3, Recharts 3, Tailwind 4 and Zustand 5 use maintained stable releases. Table 8 uses its established stable API rather than introducing the new Table 9 API in the initial slice.
- TypeScript 5.9 is pinned to the maintained version supported by the chosen TypeScript ESLint release. Tests use a Node 24.13-compatible jsdom 29; jsdom 31 requires a newer Node patch version.
- UI primitives are editable shadcn-style source components built on Radix Dialog, with Lucide icons. No remote fonts, CDNs or runtime assets are required.
- CSV decoding, SHA-256, schema validation and forms use csv, sha2, Zod and React Hook Form. Export temporary files use tempfile rather than predictable filenames.

Dependencies are development/build downloads only. Production core operations contain no network client, external API adapter, shell plugin or AI dependencies. An npm audit result describes the registry advisories at test time, not a comprehensive security certification.

- The workspace backup service uses `fs2` 0.4.3 for cross-platform available-space checks before staging and publication. It reuses existing libc and winapi resolutions. Workspace files are uncompressed and use the project's existing SHA-256, JSON and temporary-file dependencies.
- The import benchmark uses the existing locked `miniz_oxide` 0.8.9 as a development dependency for a [temporary DEFLATE layout experiment](performance-audit.md#storage-and-equivalence). Desktop event storage remains unchanged. Aggregate stage clocks are opt-in through `import-profile`. They require no telemetry or runtime service.
