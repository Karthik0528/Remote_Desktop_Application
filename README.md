# RemoteDesktop (v1.0.0)

**RemoteDesktop** is a consent-based remote desktop and remote assistance demonstration application suite for Windows 10 and Windows 11. Built on **.NET 10**, **WPF**, **ASP.NET Core**, **SQLite**, and **WebRTC (`SIPSorcery`)**, it prioritizes explicit Host approval, cryptographic identity verification, transparent active-session indicators, and zero hidden persistence.

> **Current Development Status (`v1.0.0`):** Local end-to-end builds (`Debug` & `Release`), dependency vulnerability scanning, release packaging (`Package-Release.ps1`), and `46` automated tests pass locally. Remote assistance is **strictly sandbox-based** (isolated test canvas telemetry with zero Windows `SendInput` OS injection), unattended access is **disabled**, and cross-network / external TURN connectivity across separate internet networks remains **unverified**.

---

## Technology Stack

| Layer | Technology |
| --- | --- |
| Desktop UI (`Host`, `Controller`, `SharedUI`) | .NET 10 (`net10.0-windows`), WPF, MVVM, shared Dark Theme (`DarkTheme.xaml`) |
| Screen Capture | Win32 GDI (`BitBlt` + `CAPTUREBLT`) with security-boundary error handling |
| Real-Time Media & Telemetry Transport | WebRTC (`SIPSorcery` v10.0.17) over DTLS-SRTP / SCTP DataChannels |
| Cryptography & Local Secret Protection | ECDSA P-256 (`System.Security.Cryptography`), SHA-256 cert pinning, Windows DPAPI (`ProtectedData`) |
| Signalling & Persistent Registry | ASP.NET Core (`net10.0`) + SQLite (`Microsoft.Data.Sqlite` v10.0.15) |
| Automated Testing | xUnit (`Tests`), WPF STA rendering verification, process/stream telemetry sampling |
| Release Packaging | PowerShell (`Packaging/Package-Release.ps1`), `dotnet publish`, SHA-256 manifest |

---

## Architecture

```text
+-----------------------+       HTTPS / Loopback HTTP        +-----------------------------+
|  Host (WPF Desktop)   |<--- (ECDSA P-256 Challenge/Sig) -->|  Signalling (ASP.NET Core)  |
|  - Start Sharing      |                                    |  - SQLite Device & Revoke   |
|  - Explicit Consent   |       HTTPS / Loopback HTTP        |  - Single-Use Pairing Codes |
|  - BitBlt Capture     |<---------------------------------->|  - SDP / ICE & Control Gate |
+-----------------------+                                    +-----------------------------+
            ^                                                              ^
            |         Encrypted WebRTC (SIPSorcery DTLS / SCTP)            |
            +------------------ Screen Frames + Sandbox Telemetry ---------+
                                           |
                                           v
                              +-------------------------+
                              | Controller (WPF Client) |
                              | - Remote Viewer         |
                              | - Isolated Sandbox UI   |
                              | - Saved Hosts/Profiles  |
                              +-------------------------+
```

1. **Identity & Authentication:** Host and Controller each generate an ECDSA P-256 keypair stored per Windows user via DPAPI. Registration, heartbeats, session setup, and SDP/ICE relay all require fresh nonces or timestamped signed commands verified by `Signalling`.
2. **Explicit Consent Gating:** Every connection request requires explicit Host approval. Saved devices allow convenience inspection/renaming and connection history tracking, but **never** bypass fresh Host approval.
3. **WebRTC Streaming & Backpressure:** Host streams JPEG-encoded screen chunks over an ordered `"screen-frames"` DataChannel with adaptive quality and `384 KB` / `128 KB` buffer hysteresis, while telemetry & simulated sandbox events flow over `"telemetry"`.
4. **Isolated Sandbox Control:** Controller's `SandboxCanvasSurface` only emits canvas-local pointer/key events after explicit mid-session Host consent (`RemoteControlPermission.Granted`), without calling OS input injection APIs.

---

## Project Directory Structure

```text
C:\RemoteDesktop\RemoteDesktop\
├── Controller/            # Controller WPF desktop app (Remote Viewer, Isolated Sandbox, Saved Hosts, Network Profiles)
├── Host/                  # Host WPF desktop app (Screen capture, Pairing, Approval prompts, Sandbox Monitor)
├── Shared/                # Shared models, ECDSA/DPAPI crypto, Signalling client, STUN probes, WebRTC transport
├── SharedUI/              # Shared WPF dark-theme ResourceDictionary (#0B0F19/#111827/#161E2C) and converters
├── Signalling/            # ASP.NET Core signalling server backed by SQLite
├── Tests/                 # 46 automated xUnit unit, security, reliability, performance, and UI STA tests
├── Packaging/             # Package-Release.ps1 portable win-x64 release packager + SHA256SUMS generator
├── Documentation/         # INSTALL_AND_UNINSTALL.md, PROGRESS.md, FINAL_REPORT.md
├── Directory.Build.props  # Centralized v1.0.0 assembly/package version metadata
├── RemoteDesktop.slnx     # .NET solution file
├── .gitignore             # Excludes build outputs, dist/, local DBs, DPAPI secrets, identities, and logs
└── README.md              # Project overview, security model, build/test instructions, and status
```

---

## Implemented Features

- **Consent-Based Live Screen Sharing:** 9-digit Session IDs, explicit Host approval banner, persistent active-session indicator, and one-click session termination.
- **Saved Devices Management:** Display name, platform, SHA-256 public-key thumbprint, online/offline presence, trust state, `LastConnectedDisplay`, per-device connection history, local rename, forget, and immediate revocation.
- **Saved Network Profiles:** Add, edit, delete, validate, and set default profiles (Signalling URL, optional TLS SHA-256 pin, STUN servers, TURN server/username, DPAPI-protected TURN credentials).
- **Isolated Simulated Assistance Sandbox:** Controller can request assistance mid-session; Host explicitly grants/denies/withdraws permission; events stay strictly within the sandbox test canvas.
- **Diagnostics & Telemetry:** Real process CPU %, working-set RAM MB, managed heap MB, FPS, bitrate Mbps, RTT ms, encode time ms, dropped frames, STUN UDP probing, and Signalling TLS reachability checks.
- **Portable Release Packaging:** `Packaging/Package-Release.ps1` generates standalone `win-x64` folders, `SHA256SUMS.txt`, and `dist/RemoteDesktop-1.0.0-win-x64.zip`.

---

## Security & Consent Mechanisms

- **Private Key & Credential Protection:** Local ECDSA P-256 private keys and per-profile TURN secrets are encrypted at rest with Windows DPAPI (`ProtectedData`, `CurrentUser` scope) and excluded from JSON files and Git tracking.
- **Replay & Brute-Force Defense:** Single-use authentication challenges (`ChallengeId` + nonce + expiration), signed timestamp windows on session commands, and expiring single-use 8-character pairing codes with brute-force lockouts.
- **Persistent Server Revocation:** Device revocations persist across `Signalling` restarts in SQLite (`signalling-registry.db`) and immediately block subsequent pairing/session/signalling requests with HTTP `403`.
- **Transport Security:** Non-loopback plain `http://` URLs are rejected on both client (`SignallingAuthClient`, `NetworkProfileValidator`) and server (`Signalling` returns HTTP `426 Upgrade Required` unless loopback-only). Supports optional SHA-256 TLS certificate pinning.
- **OS Security Boundary Respect & No Unattended Access:** Unattended access, background Windows services, auto-startup keys, privilege elevation, and OS `SendInput` injection are **not implemented**. Protected/locked desktop `BitBlt` failures (`Win32 error 5`) pause capture with clear status notices rather than attempting bypasses.

---

## Development Prerequisites

- Windows 10 or Windows 11 (x64)
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) (with .NET Desktop & ASP.NET Core workloads)
- Git (`git 2.47+` tested)

---

## Build & Run Instructions

```powershell
# 1. Check NuGet transitive dependency vulnerabilities
dotnet list package --vulnerable --include-transitive

# 2. Build Debug and Release configurations
dotnet build --configuration Debug
dotnet build --configuration Release

# 3. Run Signalling, Host, and Controller locally (separate PowerShell terminals)
dotnet run --project Signalling/Signalling.csproj --urls http://localhost:5241
dotnet run --project Host/Host.csproj
dotnet run --project Controller/Controller.csproj

# 4. Build the portable win-x64 release bundle (outputs to dist/, excluded from Git)
powershell -NoProfile -ExecutionPolicy Bypass -File .\Packaging\Package-Release.ps1
```

---

## Automated Test Results

Executed `dotnet test --configuration Debug --no-build` after the v1.0.0 changes:

- **Total Tests:** `46` passed, `0` failed, `0` skipped.
- **Dependency Audit:** `0` vulnerable packages reported across all projects.
- **Security & Persistence Tests:** Verified DPAPI protection, metadata tamper detection, single-use challenges, pairing code expiration/lockout, SQLite revocation persistence across restarts, malformed chunk bounds rejection, and non-loopback HTTP rejection.
- **UI Rendering Tests:** Verified dark background pixel rendering (`#0B0F19`), page-exclusive navigation across all 5 Host tabs and 5 Controller tabs, and disconnected placeholder visibility.
- **5-Cycle WebRTC Loopback Performance Sample** (1280×720 rendered frames over localhost `WebRtcScreenSession`):
  - Baseline: `113.2 MB` working set / `3.0 MB` managed heap
  - Across 5 cycles: `3.2%–10.6%` CPU per cycle sample (`36.1%` peak), `0` dropped frames, `1.00 ms` average encode time, `109–220 ms` RTT, up to `7.8 fps` / `1.08 Mbps`
  - Post-GC after 5 cycles: `10.4 MB` managed heap (`+7.4 MB` net over baseline) / `223.5 MB` working set (peak `223.5 MB`)

See [Documentation/FINAL_REPORT.md](Documentation/FINAL_REPORT.md) for the complete per-cycle metrics table.

---

## Installation & Uninstall Documentation

Full instructions for portable deployment, HTTPS reverse-proxy setup, `%LOCALAPPDATA%\RemoteDesktop` file layout, third-party dependency notices (`SIPSorcery`, `Microsoft.Data.Sqlite`, `ProtectedData`), and zero-residue clean uninstall are documented in:

- [Documentation/INSTALL_AND_UNINSTALL.md](Documentation/INSTALL_AND_UNINSTALL.md)

---

## Known Limitations

- **Sandbox-Only Remote Assistance:** Remote control events operate exclusively inside the Controller's isolated `SandboxCanvasSurface` test canvas and display as telemetry on Host; real OS cursor movement and keystroke injection (`SendInput`) are intentionally absent in v1.0.0.
- **Unattended Access Disabled:** Host consent is always required per session and per assistance request.
- **Cross-Network Connectivity Unverified:** All WebRTC streaming tests were verified on local loopback (`127.0.0.1`) plus local UDP STUN probes; multi-machine operation across two separate internet networks and live `coturn` / TURN relay fallback have **not** been tested yet.
- **Locked Desktop Boundary:** In non-interactive or locked Windows sessions, GDI `BitBlt` returns `Win32 error 5`; real desktop window capture must be validated in an interactive unlocked Windows session.

---

## Related Documentation

- [Documentation/FINAL_REPORT.md](Documentation/FINAL_REPORT.md)
- [Documentation/PROGRESS.md](Documentation/PROGRESS.md)
- [Documentation/INSTALL_AND_UNINSTALL.md](Documentation/INSTALL_AND_UNINSTALL.md)
