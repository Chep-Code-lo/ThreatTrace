# Windows x64 release qualification

Keep the executable, MSI and NSIS together for one build. Use a fresh guest per package and only synthetic records. Never run the installers, uninstaller, or release app against a developer's working profile. Signing, uploads and external reputation lookups are outside this procedure.

## 1. Select and check a build

Run the following on the build host from the repository root. The package checker reads the binaries and uses Windows Installer's read-only database API. It does not run the installers.

```powershell
. .\scripts\Import-BuildEnvironment.ps1
node scripts/verify-release-inputs.mjs
npm.cmd ci
node --test scripts/test-release-observer.mjs
npm.cmd run tauri build -- --ci --bundles "nsis,msi" -- --locked
.\scripts\Test-WindowsPackages.ps1 | Set-Content -LiteralPath target\release-manifest.json -Encoding UTF8
.\scripts\Test-WindowsPackages.ps1 -ExpectedManifest target\release-manifest.json
```

Compare each digest to a trusted record from the selected build. Re-reading a newly generated manifest verifies consistency only. SHA-256 alone cannot authenticate an unsigned publisher. The validator checks product and version resources, the x64 app PE header, MSI platform, package scope, upgrade rule, application File row, embedded Media cabinet and Authenticode state. The current gate expects unsigned test packages. The NSIS launcher itself can be x86. Verify the installed payload separately. Tauri may patch the payload with its bundle type, so compare installed hashes across reinstalls of the same package.

The input check compares the workspace, package and Tauri identities, verifies npm integrity metadata and looks for both x64 platforms' native CLI, Rolldown, Lightning CSS and Tailwind packages. It records the active Node, Rust and Cargo versions and SHA-256 of each lockfile after normalizing line endings to LF. The Windows 2025 and Ubuntu 24.04 CI jobs use `npm ci`, Cargo `--locked` and a final tracked lockfile diff. Linux builds without bundling. Windows builds both unsigned packages. The hosted images, Node 24 patch release, stable Rust and system libraries can change. These checks track input drift without establishing bit-for-bit reproducibility.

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

## 3. Interactive standard-user VM matrix

Use a fresh snapshot per package and another per upgrade. Prepare an isolated Windows x64 VM with WebView2 and a verified offline Node 24 distribution on PATH. Use a separate **standard user** for every app operation and 64-bit Windows PowerShell. An administrator can approve the per-machine MSI prompt. Leave the default current-user NSIS installation under the standard account. Disconnect networking, clipboard and writable host shares before the clean snapshot. Never run a test installer on the build host.

In a guest-only directory place the trusted manifest, the **one** selected installer under its original filename, `Test-InteractiveRelease.ps1`, `Measure-ReleaseSession.ps1`, `verify-release-workspace.mjs` and the unmodified [synthetic sample-events.evtx](../test-data/README.md). Verify the files against the build host's trusted digests. Open a shell there. Use `nsis` in the other clean snapshot.

```powershell
$results = (New-Item -ItemType Directory -Path .\observations).FullName
$guest = @{
    DisposableGuest = $true
    Package = 'msi'
    Manifest = (Get-Item .\release-manifest.json).FullName
    Results = $results
}
.\Test-InteractiveRelease.ps1 @guest -Stage Clean
```

For each subsequent checkpoint run `.\Test-InteractiveRelease.ps1 @guest -Stage NAME` with the exact stage name below. Close the app first unless the stage is **Display**. The harness never starts or stops an app, installs packages, changes scaling or enables a debug service. It rejects a connected or unrecognized VM, administrative group membership, the SYSTEM session and missing prior checkpoints. Each result uses a new JSON filename. Keep full backups and results inside the disposable guest.

| Stage | Operator action and expected result |
| --- | --- |
| `Installed` | Install the candidate with default settings, **clear automatic launch**, and record prompts, location, shortcuts and uninstall registration. Start the checkpoint before first launch. Launch from Start when prompted, wait for idle sampling, confirm an empty dashboard, schema 9 and Settings, then close normally. The script checks the installed version and size, watches the actual executable and requires live WebView2 descendants and the expected per-user database. |
| `Populated` | Open the app and import only `sample-events.evtx` twice with deduplication. Verify seven stored, seven skipped on repeat, search, raw frame, rendered XML, EventID 4104 and EventRecordID 9007199254740993. Review an alert, inspect rule history and IOC observations and rescan without changing rules. Bookmark one event in one new case. Add exactly one note, `P26 retained`. Acquire the same fixture once from the case, run **Verify SHA-256** once and export a verified copy. Compare it to the source. Export and inspect a scoped report. In Settings choose **Full workspace backup**, save `observations\sample.ttworkspace`, wait for completion and close. |
| `Changed` | Reopen and add the second note `P26 rollback`. Close. In this synthetic VM only, move the sole UUID-named managed `.bin` from `%LOCALAPPDATA%\app.threattrace.desktop\evidence` to a new folder outside the workspace. Keep it there. The check requires the additional note and missing managed copy. |
| `Restored` | In Settings choose **Restore full workspace**, select the same archive, confirm **Replace workspace** and wait for completion. Confirm the later note disappeared. Inspect the retained case and run **Verify SHA-256** again. Close. The check requires the restored copy, custody, restore audit action, unchanged archive digest and original logical data. |
| `Restarted` | Run the checkpoint, launch when prompted, inspect the retained dashboard and close after sampling. Verify the reopened workspace is consistent. |
| `Uninstalled` | Perform normal removal in the VM with data deletion **unchecked**. Confirm shortcuts and registration were removed. The script checks executable absence, exact retained database SHA-256 and managed bytes. |
| `Reinstalled` | Install the same package again with automatic launch off. The script checks the reinstalled binary hash and unchanged workspace before launch. |
| `Reopened` | Launch when prompted. Inspect retained cases, search, detection, evidence and report history. Close after sampling. The script rechecks persistent content and integrity. |

The observer requires a closed, cleanly checkpointed test database under 64 MiB. It checks the fixed synthetic fixture hash, copies SQLite into a private temporary directory and opens only the copy read-only. It validates integrity, foreign keys, contiguous migrations, seven exact source frames and both sets of offsets, high-precision identifiers, two historical alert links and the seven expected IP observations. A digest covers stable events, analysis associations, the case, note and links. The managed file must match the recorded SHA-256. The operator remains responsible for visual behavior, exports, prompts and shortcut removal. Run the database-only `.ttbackup` [recovery procedure](recovery-testing.md) separately to avoid altering this sequence.

### Native DPI and resolution

After `Installed`, use the guest's actual display controls. For **each** of 1366×768, 1920×1080 and 2560×1600 select **each** of 100%, 125%, 150% and 175%. Show the installed app on that monitor and run the following once per combination.

```powershell
.\Test-InteractiveRelease.ps1 @guest -Stage Display
```

The observer reads physical monitor pixels, window DPI and client size via Win32. Check text, navigation, scrolling, keyboard focus, table controls, details and confirmation buttons manually. Close the app after the last sample and run `.\Test-InteractiveRelease.ps1 @guest -Stage DisplayMatrix` to require all 12 native observations for the same installed payload. Record unavailable modes explicitly. Debug viewport emulation cannot qualify native scaling.

### Genuine upgrade

Revert to a clean snapshot and repeat `Clean` with a new results directory. Place a trusted, originally released, strictly older package and its manifest in a separate guest directory. Use the same family and architecture. Install it, prepare the same seven-event case, links and verified evidence described under `Populated`, and preserve its own compatible backup. Close the old app and run the first command below with its actual schema. Upgrade in place to the candidate, leave automatic launch off and run the second command. Launch on request and recheck the earlier records.

```powershell
$prior = @{ PreviousManifest = '.\previous\release-manifest.json'; PreviousSchema = 9 }
.\Test-InteractiveRelease.ps1 @guest @prior -Stage Prior
# Perform the in-place installer upgrade in the guest here.
.\Test-InteractiveRelease.ps1 @guest @prior -Stage Upgraded
```

The checks require a lower prior version, distinct executable and installer digests, a matching MSI UpgradeCode where applicable, the installed version transition, migration history and preserved logical data. Confirm release provenance independently. A relabelled binary, same-version reinstall or synthetic version bump is ineligible. If a compatible, genuine previous package is unavailable, mark upgrade **NOT RUN**.

## 4. Interactive timing

In a disposable VM with the app closed, start the observer in a PowerShell session under the standard user. Then launch the installed app normally and leave it idle.

```powershell
.\Measure-ReleaseSession.ps1 -Version 0.1.0 -IdleSeconds 30
```

The observer starts and stops no processes. It samples the first responsive window at 50 ms intervals, then waits five seconds before sampling private bytes and working set approximately once per second for the host and its WebView2 descendants. A responsive window can precede a populated dashboard. The tree working set can count shared pages more than once. Record at least three cold and three warm launches separately with version, installed hash, CPU, memory, display settings, WebView2 and guest Windows build. Report the median and range. Keep debug smoke numbers separate.

## 5. Recorded status

### P26 observer and VM availability · 2026-12-28

The final 09:57 Bangkok 0.1.0 build passed the static package check and the second read against `target/qualification-P26.json`. A deliberately incorrect expected NSIS digest was rejected. All three files were unsigned. The MSI contained one matching x64 application, a per-machine install scope and the existing UpgradeCode. The NSIS launcher was x86. See the [verification record](verification.md) for the host digests.

Each installer ran separately in a fresh offline Windows Sandbox x64 guest with WebView2. Both used the noninteractive SYSTEM session. Durations cover staging, guest lifecycle checks and teardown. They do not measure application startup.

| Package and SHA-256 prefix | Install x64 payload | Silent uninstall | LocalAppData sentinel | Reinstall hash | Total seconds |
| --- | --- | --- | --- | --- | ---: |
| MSI `2E90897C9078D96C` | Passed | Passed | Preserved | Matched | 282.2 |
| NSIS `EF9EB4EAC41C8CF5` | Passed | Passed | Preserved | Matched | 38.6 |

The local results are `target/qualification-P26-msi.json` and `target/qualification-P26-nsis.json`. At 10:03:28 Bangkok, `wsb.exe list --raw` returned no remaining guests. A retained sentinel alone gives no assurance that a populated workspace survives uninstall.

The new observer's three isolated tests passed against migrations 001–009. They cover the rollback marker, relocated evidence, a changed alert, lost observations, frame corruption, missing migration history, same-size evidence tampering, invalid managed paths and a pending WAL. A separate temporary probe used the actual debug Rust core to import the binary fixture twice, create a linked investigation, verify evidence, save a full archive, add the marker and move the synthetic managed copy outside the workspace. The observer found the copy absent. Full restore and a second verification reproduced the initial logical digest and evidence SHA-256. This was a local core integration check in a disposable directory.

PowerShell parsed the scripts, compiled the Win32 monitor observer and rejected an unconfirmed guest and the primary host before reading any workspace. The release input check passed on Windows, including with an empty Cargo home. Both platform configurations were inspected. Hosted CI execution requires a separate run.

The isolated MSI guest returned Windows error `0x80070520` for an `ExistingLogin` probe. No interactive standard-user Windows VM or genuine lower-version release was available. The installed-app checks for first launch, schema migration, EVTX, analysis, investigation, evidence, full workspace recovery, restart, actual workspace preservation, genuine upgrade and the 12 native display combinations per installer are **NOT RUN**. The checkout's version history and both existing installer families identify only 0.1.0. No installer or uninstaller was run on the primary host.

### Historical 08:52 build · 2026-12-28

The 08:52 Bangkok build passed the static checks and expected-digest comparison. The [verification record](verification.md) contains the host artifact hashes. Windows Sandbox CLI 0.8.114.0 created two separate offline guests. Both passed x64 and WebView2 preflight and the following checks.

| Package SHA-256 prefix | Install and x64 payload | Silent uninstall | LocalAppData sentinel | Reinstall and matching installed hash |
| --- | --- | --- | --- | --- |
| NSIS `85326A5E2DCA71C7` | Passed | Passed | Preserved | Passed |
| MSI `A88CC19161C2FD3A` | Passed | Passed | Preserved | Passed |

The guest checks used noninteractive SYSTEM with an explicit NSIS installation directory and the default MSI per-machine directory. Each sandbox was destroyed after its run. The CLI listed no remaining guests. Local ignored files `target/qualification-current.json`, `target/qualification-current-nsis.json` and `target/qualification-current-msi.json` captured the checked hashes and lifecycle results.

The standard-user session, release UI, installed-app timing, upgrade from a previous version and real workspace retention remain **NOT RUN**. The headless sandbox had no existing interactive login. Both builds had version 0.1.0. No installer was executed on the host.

### Historical baseline

The initial December 28 check used the pre-existing 0.1.0 packages listed in [Windows packaging](verification.md#windows-x64-packaging). Read-only metadata and digest comparisons passed. A deliberately altered expected NSIS digest was rejected. The headless NSIS and MSI lifecycles passed in separate offline Windows Sandbox instances with WebView2. Initial MSI attempts exceeded a 120-second deadline. The last logged stage during the wait was Windows software restriction verification. A longer five-minute per-action limit allowed the lifecycle test to finish without changing security policy.
