# Windows x64 release qualification

Keep the executable, MSI and NSIS together for one build. Use a fresh guest per package and only synthetic records. Never run the installers, uninstaller, or release app against a developer's working profile. Signing, uploads and external reputation lookups are outside this procedure.

## 1. Select and check a build

Run the following on the build host from the repository root. The package checker reads the binaries and uses Windows Installer's read-only database API. It does not run the installers.

```powershell
. .\scripts\Import-BuildEnvironment.ps1
npm.cmd ci
npm.cmd run tauri build -- --ci --bundles "nsis,msi" -- --locked
.\scripts\Test-WindowsPackages.ps1 | Set-Content -LiteralPath target\release-manifest.json -Encoding UTF8
.\scripts\Test-WindowsPackages.ps1 -ExpectedManifest target\release-manifest.json
```

Compare each digest to a trusted record from the selected build. Re-reading a newly generated manifest verifies consistency only. SHA-256 alone cannot authenticate an unsigned publisher. The validator checks product and version resources, the x64 app PE header, MSI platform, package scope, upgrade rule, application File row, embedded Media cabinet and Authenticode state. The current gate expects unsigned test packages. The NSIS launcher itself can be x86. Verify the installed payload separately. Tauri may patch the payload with its bundle type, so compare installed hashes across reinstalls of the same package.

## 2. Disposable unattended lifecycle check

Use Windows Sandbox with `wsb.exe` and WebView2 already present in the guest image. Run each command independently and sequentially. A failure is not permission to disable policy checks or to fall back to installing on the host.

```powershell
.\scripts\Test-WindowsSandbox.ps1 -Package nsis -ExpectedManifest target\release-manifest.json -Verbose
.\scripts\Test-WindowsSandbox.ps1 -Package msi -ExpectedManifest target\release-manifest.json -Verbose
```

The script starts a uniquely identified disposable sandbox with networking, clipboard, printer, audio input, camera and virtual GPU disabled. It verifies the guest identity, x64 environment, absent network and registered WebView2. A dedicated read-only mapping contains only the selected installer and a random session marker. The script copies and rechecks the package inside the guest. Installation, normal silent removal and same-package reinstallation run only in that guest. The harness compares the installed payload version, x64 machine type, byte length and reinstall hash. It checks a synthetic sentinel in the guest LocalAppData directory after removal and reinstall. Cleanup stops only the created guest and removes its staging files. If interrupted outside the cleanup block, inspect `wsb.exe list --raw` and identify the matching random staging directory before stopping only that guest.

The CLI runs these checks in a noninteractive SYSTEM session. NSIS uses a guest-only destination to avoid WOW64 system-profile redirection. MSI uses the per-machine default. This checks the installer lifecycle and preservation of a sentinel. A normal user session, actual workspace retention, upgrade and interactive startup need the checks below.

| Guest exit code | Meaning |
| --- | --- |
| 10–15 | Guest identity, sandbox isolation or WebView2 preflight failed |
| 16–19 | Wrong marker or hash, no local profile or a nonempty target |
| 20, 28, 29 | Initial installation, uninstallation or reinstallation exceeded five minutes |
| 21–24 | Removal, install location, metadata or installed architecture check failed |
| 25–27 | Sentinel was lost or the reinstalled binary changed |
| 30 | MSI timeout with the last logged action in software restriction verification |
| 230 | Guest step completed successfully |
| 10000 plus installer exit code | A package process returned an error |

## 3. Interactive VM matrix

Test both package families independently. Prepare a disposable Windows x64 VM with WebView2, an administrator for installation when required, and a separate standard user. Keep the network disconnected and clipboard and shared writes off. Take a clean snapshot. Copy only the checked installer, the observer script and [synthetic test data](../test-data/README.md) to the guest. Verify all hashes again inside the guest.

1. Install with the standard package defaults. Record any elevation prompt, destination, Start menu entries, uninstall entry and Windows build. MSI is per-machine and NSIS defaults to the current user. Launch the app from a standard user account.
2. Check the empty dashboard and Settings. Confirm the expected schema in the current [handoff](DEVELOPMENT_STATUS.md) and the workspace under `%LOCALAPPDATA%\app.threattrace.desktop`. Record startup and idle memory using the observer below.
3. Import `sample-events.evtx` twice. Verify seven stored events, seven duplicate occurrences on repeat, source SHA-256, the exact binary frame, separate rendered XML, EventID 4104, and EventRecordID 9007199254740993. Confirm search, rule version, alert review, IOC observations and a repeated rescan without new duplicates.
4. Create a synthetic case, add a note, link an event, acquire the sample as evidence and run SHA-256 verification. Export a verified copy outside application storage. Compare it byte-for-byte with the source, export a report and inspect its scope and references.
5. Save an unencrypted database backup to a new guest-only file. Preserve managed evidence separately. Change one test note, restore the backup with confirmation and check the expected rollback. Reverify the managed copy. Close and reopen the app with the same standard user. Confirm event, case, note, alert, IOC, custody and report activity persist.
6. In a separate clean snapshot, install the preceding compatible version of the same package family, populate a synthetic workspace and back it up. Upgrade to the candidate. Verify migration history, event search, rule history, observations, case notes and evidence. Reinstalling the same version does not test upgrade.
7. With the app closed, record hashes of the managed evidence and the test database plus any WAL sidecar. Perform a normal uninstall without selecting data deletion. Confirm the application and shortcuts were removed. Before relaunch, verify the retained files. Reinstall the same package, relaunch and verify logical data, evidence hashes and workspace location again.
8. Revert the VM and repeat for the other installer. Record each step as passed, failed, environment blocked or not run. Keep failures visible, including the exact stage and installer exit code, without collecting personal logs.

## 4. Interactive timing

In a disposable VM with the app closed, start the observer in a PowerShell session under the standard user. Then launch the installed app normally and leave it idle.

```powershell
.\Measure-ReleaseSession.ps1 -Version 0.1.0 -IdleSeconds 30
```

The observer starts and stops no processes. It samples the first responsive window at 50 ms intervals, then waits five seconds before sampling private bytes and working set approximately once per second for the host and its WebView2 descendants. A responsive window can precede a populated dashboard. The tree working set can count shared pages more than once. Record at least three cold and three warm launches separately with version, installed hash, CPU, memory, display settings, WebView2 and guest Windows build. Report the median and range. Keep debug smoke numbers separate.

## 5. Recorded status

### Rebuilt 0.1.0 packages · 2026-12-28

The 08:52 Bangkok build passed the static checks and expected-digest comparison. The [verification record](verification.md) contains the host artifact hashes. Windows Sandbox CLI 0.8.114.0 created two separate offline guests. Both passed x64 and WebView2 preflight and the following checks.

| Package SHA-256 prefix | Install and x64 payload | Silent uninstall | LocalAppData sentinel | Reinstall and matching installed hash |
| --- | --- | --- | --- | --- |
| NSIS `85326A5E2DCA71C7` | Passed | Passed | Preserved | Passed |
| MSI `A88CC19161C2FD3A` | Passed | Passed | Preserved | Passed |

The guest checks used noninteractive SYSTEM with an explicit NSIS installation directory and the default MSI per-machine directory. Each sandbox was destroyed after its run. The CLI listed no remaining guests. Local ignored files `target/qualification-current.json`, `target/qualification-current-nsis.json` and `target/qualification-current-msi.json` captured the checked hashes and lifecycle results.

The standard-user session, release UI, installed-app timing, upgrade from a previous version and real workspace retention remain **NOT RUN**. The headless sandbox had no existing interactive login. Both builds had version 0.1.0. No installer was executed on the host.

### Historical baseline

The initial December 28 check used the pre-existing 0.1.0 packages listed in [Windows packaging](verification.md#windows-x64-packaging). Read-only metadata and digest comparisons passed. A deliberately altered expected NSIS digest was rejected. The headless NSIS and MSI lifecycles passed in separate offline Windows Sandbox instances with WebView2. Initial MSI attempts exceeded a 120-second deadline. The last logged stage during the wait was Windows software restriction verification. A longer five-minute per-action limit allowed the lifecycle test to finish without changing security policy.
