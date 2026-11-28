# RemoteDesktop v1.0.0 — Final Engineering & Release Report

## 1. Delivered Scope

1. **Saved Devices Management (`Host` & `Controller`):**
   - Displays device name, platform, public-key SHA-256 thumbprint, online status, trust state, and `LastConnectedDisplay`.
   - Supports per-device connection history inspection (`SelectedDeviceHistory`), local display-name renaming (`RenameDeviceAsync`), forgetting (`RemoveDeviceAsync`), and authorization revocation (`RevokeDeviceAsync`).
   - Saved devices are stored locally under `%LOCALAPPDATA%\RemoteDesktop\<Role>\trusted-devices.json` and **never** bypass fresh explicit Host approval for new sessions.

2. **Saved Network Profiles Management:**
   - Added named profiles (`NetworkProfile`, `LocalNetworkProfileStore`, `NetworkProfileValidator`) for Signalling URL, optional SHA-256 TLS pin, STUN server list, optional TURN URL/username, and DPAPI-encrypted TURN credentials (`turn-cred-{profileId}.dpapi`).
   - Supports adding, editing, deleting, validating, and selecting a default profile in both Host (**Diagnostics & History**) and Controller (**Quality & Network**).
   - Rejects non-loopback `http://` URLs, malformed 64-hex SHA-256 thumbprints, non-`stun:`/`stuns:` STUN URIs, and non-`turn:`/`turns:` TURN URIs. No Wi-Fi credentials or auto-connect features exist.

3. **Isolated Simulated Remote Assistance Sandbox (Zero OS Input Injection):**
   - Fixed `Request Control` / `Release Control` command states and implemented signed mid-session consent negotiation through Signalling (`/api/sessions/control-request`, `/api/sessions/{sessionId}/control-pending`, `/api/sessions/control-decision`).
   - Controller exposes an **Isolated Sandbox Test Canvas** (`SandboxCanvasSurface`) capturing canvas-local pointer moves, clicks, and key labels only when `IsSandboxControlActive` (`IsConnected && RemotePermission == Granted`).
   - Events travel over the encrypted WebRTC `telemetry` DataChannel (`SimulatedSandboxEvent`) and display in Host's `SandboxActivitySummary` only while Host permission remains `Granted`. Host denial, withdrawal (`Revoke Control`), or session termination immediately returns Controller to non-control state. **No Windows `SendInput` or privilege elevation APIs are called.**

4. **Reliability, Safe Cleanup & Shutdown:**
   - Added bounded non-deadlocking disposal in `HostViewModel.Dispose()` and verified immediate teardown on Disconnect / Revoke / Terminate / Window close.
   - Configured `Signalling/appsettings.json` (`"Urls": "http://localhost:5241"`) so the standalone packaged `Signalling.exe` binds its default loopback port consistently alongside `dotnet run`.

5. **Release Versioning, Packaging & Documentation:**
   - Added `Directory.Build.props` (`Version 1.0.0`).
   - Created `Packaging/Package-Release.ps1` producing `dist/RemoteDesktop-1.0.0-win-x64` (`Host`, `Controller`, `Signalling`, `Documentation`, `SHA256SUMS.txt`) and `dist/RemoteDesktop-1.0.0-win-x64.zip` (`21.03 MB`, `73` checksummed files) without background services or auto-start entries.
   - Created `Documentation/INSTALL_AND_UNINSTALL.md` covering installation, HTTPS/profile setup, DPAPI storage, third-party dependency notices, and clean uninstall.

---

## 2. Measured Performance & Memory Validation

Measured via `Tests.ReleaseSecurityAndPerformanceTests.PerformanceValidation_RepeatedWebRtcStreaming_MeasuresActualMetricsWithoutLeaks` over **5 consecutive local `WebRtcScreenSession` streaming cycles** (15 rendered 1280×720 JPEG frames per cycle, awaiting 12 decoded frames + telemetry window updates):

| Cycle | Process CPU (%) | Working Set RAM (MB) | Managed Heap (MB) | Measured FPS | Bitrate (Mbps) | Measured RTT (ms) | Avg Encode (ms) | Dropped Frames |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline (post-GC) | — | 113.2 MB | 3.0 MB | — | — | — | — | — |
| Cycle 1 | 10.6% | 216.3 MB | 21.6 MB | 3.6 fps | 0.50 Mbps | 109 ms | 1.00 ms | 0 |
| Cycle 2 | 3.2% | 213.4 MB | 13.5 MB | 0.0 fps* | 0.00 Mbps* | 0 ms* | 1.00 ms | 0 |
| Cycle 3 | 4.7% | 220.3 MB | 14.7 MB | 4.9 fps | 0.69 Mbps | 220 ms | 1.00 ms | 0 |
| Cycle 4 | 3.3% | 222.0 MB | 18.7 MB | 7.8 fps | 1.08 Mbps | 126 ms | 1.00 ms | 0 |
| Cycle 5 | 3.2% | 223.5 MB | 17.4 MB | 7.7 fps | 1.08 Mbps | 156 ms | 1.00 ms | 0 |
| Post-GC (after 5 cycles) | Peak: 36.1% | 223.5 MB (Peak: 223.5 MB) | 10.4 MB (+7.4 MB) | — | — | — | — | 0 total |

*\*In Cycle 2, all 12 awaited frames completed before the 1-second telemetry rollup window fired, leaving Cycle 2's window sample at 0.0. Managed heap returned from peak 21.6 MB to 10.4 MB after GC (`+7.4 MB` net delta vs. baseline after initializing `SIPSorcery` singletons), confirming no unbounded managed memory leak.*

---

## 3. Verification Matrix & Findings

| Verification Check | Result | Scope & Observations |
| --- | --- | --- |
| `dotnet list package --vulnerable --include-transitive` | **Pass (0 vulnerabilities)** | Checked `Controller`, `Host`, `Shared`, `Signalling`, `Tests` against NuGet index. |
| `dotnet build --configuration Debug` | **Pass (0 warnings, 0 errors)** | Full solution (`Shared`, `Signalling`, `Host`, `Controller`, `Tests`). |
| `dotnet build --configuration Release` | **Pass (0 warnings, 0 errors)** | Full solution with `Directory.Build.props` `v1.0.0`. |
| `dotnet test --configuration Debug --no-build` | **Pass (46 / 46 passed, 0 failed, 0 skipped)** | Covers DPAPI, ECDSA auth, SQLite restart recovery, TLS/HTTPS rules, Saved Devices, Network Profiles, Simulated Sandbox consent, malformed packets/replay/revocation security, 5-cycle WebRTC performance, and STA WPF dark-theme page-exclusivity tests. |
| `Packaging\Package-Release.ps1` | **Pass (`21.03 MB` zip, `73` SHA-256 entries)** | Verified clean release staging into `dist\RemoteDesktop-1.0.0-win-x64`. |
| Live Packaged Runtime & 10-Tab UIA Smoke Test | **Pass (`Signalling` + `Host` 5 tabs + `Controller` 5 tabs)** | Verified `http://localhost:5241/health` returned `healthy` and both WPF windows stayed running while UIA selected all 10 navigation tabs. |

*Minor non-fatal observation noted in debug crash log during xUnit STA tests:* When `DeviceTrustWorkspace.BeginInitialize()` runs during synchronous `[STAFact]` test construction before a WPF `Dispatcher` message loop starts, background `await` continuations resume off-STA and log `NotSupportedException` if updating `ObservableCollection`s prior to dispatcher pumping; normal interactive WPF application startup (`App.xaml`) pumps a `DispatcherSynchronizationContext`.

---

## 4. Known Limitations & Unverified Scope (Manual Testing Required)

- **Cross-Network Multi-Device Internet Test Not Performed:** All signalling and WebRTC runs executed over local loopback (`127.0.0.1`) on a single machine. End-to-end connectivity across **two separate laptops on distinct networks/NATs** and **TURN relay** fallback (using an external `coturn`/TURN server) has **not** been tested here.
- **Interactive Unlocked Desktop Screen Capture:** Because the automation shell runs in a locked/non-interactive session, `BitBlt` returned `Win32 error 5` (`ERROR_ACCESS_DENIED`), proving security boundary respect while delegating frame-encoding verification in tests to a `RenderTargetBitmap` fallback. Real desktop window capture (`BitBlt` + `CAPTUREBLT`) and dual-laptop simulated assistance should be validated manually in unlocked Windows sessions.
- **Manual Dual-Laptop Verification Steps:**
  1. Deploy `Signalling` behind HTTPS TLS termination on a reachable server (or use `http://localhost:5241` for single-PC tests).
  2. Configure a matching HTTPS + STUN/TURN profile on both laptops (**Diagnostics & History** on Host, **Quality & Network** on Controller).
  3. Run `RemoteDesktop.Host.exe` -> click **Start Sharing** -> generate a Pairing Code -> launch `RemoteDesktop.Controller.exe` -> pair/connect using the 9-digit Session ID.
  4. Approve on Host, confirm live desktop video streams into Remote Viewer, click **Request Control**, approve on Host, test pointer/key telemetry inside the isolated **Simulated Assistance Sandbox** canvas, then test **Revoke Control** and **Terminate Session**.
