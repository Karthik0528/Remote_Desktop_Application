# RemoteDesktop — Installation, Configuration & Clean Uninstall Guide

## Overview

RemoteDesktop v1.0.0 is a portable, consent-based remote desktop assistance application suite consisting of three standalone executables:

- **Host** (`Host\RemoteDesktop.Host.exe`): Shares the local screen only after explicit Host consent. Never installs background services, scheduled tasks, or Windows startup entries.
- **Controller** (`Controller\RemoteDesktop.Controller.exe`): Connects to an active Host Session ID to view the screen and optionally request isolated simulated sandbox control.
- **Signalling** (`Signalling\Signalling.exe`): ASP.NET Core authentication & WebRTC signalling coordinator backed by SQLite.

## Prerequisites

- **OS:** Windows 10 or Windows 11 (x64)
- **Runtime (framework-dependent package):** .NET 10.0 Desktop Runtime (`Microsoft.WindowsDesktop.App 10.0.x`) and ASP.NET Core Runtime (`Microsoft.AspNetCore.App 10.0.x`). *(Not required if packaged with `-SelfContained`.)*

## Installation

1. Verify archive integrity against `SHA256SUMS.txt` if desired (`Get-FileHash`).
2. Extract `RemoteDesktop-1.0.0-win-x64.zip` to an installation directory (for example `C:\Program Files\RemoteDesktop` or a user folder such as `C:\Apps\RemoteDesktop`).
3. No installer elevates privileges, modifies the Windows Registry, or registers Windows Services or auto-start entries. Applications run strictly on-demand when launched by the user.

## Configuration

### Signalling Server (`Signalling`)

- Local development / single-machine testing uses `http://localhost:5241` (loopback only).
- **Internet / multi-network deployment requires HTTPS (TLS 1.2/1.3).** Put `Signalling` behind a reverse proxy with TLS termination (Caddy, Nginx, IIS, or ASP.NET Core Kestrel HTTPS certificate) and set `ASPNETCORE_URLS`. Non-loopback plain HTTP URLs are rejected by `SignallingAuthClient` and `NetworkProfileValidator`.
- Persistent device registry, revocations, pairing audit, and signal queues are stored in SQLite (`signalling-registry.db` under the Signalling content/app data path).

### Host & Controller Network Profiles

1. Launch **Host** (`RemoteDesktop.Host.exe`) and/or **Controller** (`RemoteDesktop.Controller.exe`).
2. Open **Diagnostics & History** (Host) or **Quality & Network** (Controller).
3. Under **Saved Network Profiles**, select, create, edit, or delete named profiles containing:
   - `Signalling URL` (`https://...` for remote networks, or `http://localhost:...` for loopback testing)
   - `Pinned TLS Cert SHA-256 Thumbprint` (optional 64-hex pin for private CA/self-signed servers)
   - `STUN Servers` and optional `TURN URL`, `TURN Username`, and `TURN Credential`
4. Sensitive TURN credentials and ECDSA P-256 device private keys are encrypted at rest per Windows user using Windows DPAPI (`ProtectedData`).

### Storage Locations

All local client data is stored under the user's profile:

```text
%LOCALAPPDATA%\RemoteDesktop\
  ├── Host\
  │   ├── device-identity.json
  │   ├── device-key.dpapi
  │   ├── trusted-devices.json
  │   ├── session-history.json
  │   ├── security-audit.json
  │   ├── network-profiles.json
  │   └── turn-cred-*.dpapi
  └── Controller\
      └── (same per-role files)
```

## Security Model & Consent Guarantees

- **Explicit Consent Only:** Unattended access is disabled. Saved devices never bypass fresh Host session approval.
- **No OS Input Injection:** Remote assistance uses an isolated simulated test canvas and WebRTC DataChannel telemetry; Windows `SendInput` or privilege elevation APIs are not used.
- **Protected Content Respect:** Desktop capture skips restricted Windows security boundaries (UAC prompts, locked desktop, DRM/protected windows) and surfaces clear status messages instead of attempting bypasses.

## Third-Party Dependency Notices

Key open-source runtime dependencies included or referenced by RemoteDesktop:

| Package | Purpose | Project |
|---|---|---|
| `SIPSorcery` | WebRTC PeerConnection, DTLS-SRTP, DataChannel, ICE | Shared |
| `Microsoft.Data.Sqlite` | Persistent device registry, revocation, & signalling DB | Signalling |
| `System.Security.Cryptography.ProtectedData` | Windows DPAPI private key & TURN credential protection | Shared |
| `Microsoft.Extensions.Logging.*` / `NETCore` | Logging abstractions & runtime primitives | All |

Refer to each package's NuGet metadata / repository license (BSD-3-Clause for `SIPSorcery`; MIT for Microsoft packages).

## Clean Uninstall

Because RemoteDesktop creates **no** Windows Services, Scheduled Tasks, Registry Run keys, or system drivers, uninstallation is completely clean:

1. Close `RemoteDesktop.Host.exe`, `RemoteDesktop.Controller.exe`, and `Signalling.exe`.
2. Delete the extracted application folder (e.g., `C:\Apps\RemoteDesktop`).
3. Remove all local DPAPI keys, profiles, device trust lists, and logs:
   ```powershell
   Remove-Item -Recurse -Force "$env:LOCALAPPDATA\RemoteDesktop"
   ```
4. If you hosted a local Signalling server, delete its SQLite database file (`signalling-registry.db`).
