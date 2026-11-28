# RemoteDesktop Development Progress & Architecture Log

## Project Overview

RemoteDesktop is a consent-based, low-latency remote desktop application for Windows 10 and Windows 11 built with **.NET 10**, **WPF (MVVM)**, **ASP.NET Core Signalling (SQLite-backed)**, and **WebRTC (`SIPSorcery`)**.

---

## Roadmap

| Phase | Scope | Status |
| --- | --- | --- |
| **Phase 1–5** | Dashboards, DPAPI ECDSA identity, SQLite registration, pairing & security review | **Completed** |
| **Phase 6** | Secure connectivity (TLS validation, presence, STUN/TURN config, diagnostics) | **Completed** |
| **Phase 7** | Consent-based screen sharing (Windows capture + WebRTC streaming + Viewer) | **Completed** |
| **Phase 7B** | Screen-sharing reliability, connection recovery, timeouts & performance diagnostics | **Completed** |
| **Phase 7C** | WPF UI rendering, page-exclusivity & dark-theme bug fixes | **Completed** |
| **Phase 8** | Saved Devices, Saved Network Profiles & Isolated Simulated Assistance Sandbox | **Completed** |
| **Phase 9–11** | Reliability hardening, 5-cycle performance/leak validation & security testing | **Completed** |
| **Phase 12** | Version metadata, Release packaging (`Package-Release.ps1`) & Install/Uninstall docs | **Completed** |

---

## Corrective UI Milestone (Phase 7C)

### Root Causes Fixed
1. **Overlapping Pages / Activity Log Appearing on Dashboard & Remote Viewer:**
   - Page containers in `Host/MainWindow.xaml` and `Controller/MainWindow.xaml` previously bound `Visibility` through `EqualityConverter`, which returns `bool` instead of `System.Windows.Visibility`. WPF silently failed the type conversion and left all 5 pages at `Visibility.Visible` simultaneously.
   - Added `EqualityToVisibilityConverter` (`EqualityToVis` in `SharedUI/Converters/UiConverters.cs` and `DarkTheme.xaml`) and updated every page container (`PageSession`, `PageDevices`, `PageDiagnostics`, `PageQuality`, `PageActivity` in Host; `PageViewer`, `PageDevices`, `PageDiagnostics`, `PageSettings`, `PageActivity` in Controller) to bind via `EqualityToVis`.
2. **White Main Content Background & Low-Contrast Text:**
   - WPF implicit `<Style TargetType="{x:Type Window}">` does not apply to derived `MainWindow` classes, causing `Host.MainWindow` and `Controller.MainWindow` to default to a white background (`#FFFFFF`) while text used light colors.
   - Added explicit `x:Key="DarkWindowStyle"` and set `Background="{StaticResource WindowBgBrush}"` / `Foreground="{StaticResource TextPrimaryBrush}"` directly on both `<Window>` elements and root `<Grid>`s.
3. **Consistent Dark Palette & Readable Disabled States:**
   - Applied `#0B0F19` main background, `#111827` sidebar, `#161E2C` cards, `#F1F5F9` primary text, `#94A3B8` secondary text, `#3B82F6` accent, and `#273449` borders in `SharedUI/Themes/DarkTheme.xaml`.
   - Added explicit dark disabled-state backgrounds (`#1E293B`), borders (`#334155`), and text (`#94A3B8`) across all button, text-box, and toggle styles.
   - Added a distinct, bordered disconnected placeholder card in Controller's Remote Viewer.

---

## Verified Results (v1.0.0 Final Release Milestone)

- **Vulnerability Scan (`dotnet list package --vulnerable --include-transitive`):** **0 vulnerable packages** across `Host`, `Controller`, `Shared`, `Signalling`, and `Tests`.
- **Debug & Release Builds:** Both configurations built with **0 warnings and 0 errors**.
- **Automated Test Suite (`dotnet test`):** **46 passed, 0 failed, 0 skipped**.
  - Added `ReleaseSecurityAndPerformanceTests` covering Saved Devices rename/history/revoke/forget, Saved Network Profiles CRUD/validation/DPAPI credential isolation, end-to-end simulated assistance consent & withdrawal, malformed packet/replay/revocation/HTTP-blocking security hardening, and a 5-cycle WebRTC performance & leak check.
  - Note: Real OS mouse/keyboard input injection (`SendInput`) is intentionally **not** implemented; remote assistance operates strictly inside an isolated test canvas.
- **Release Packaging & Packaged UIA Smoke Verification:** `Packaging\Package-Release.ps1` produced `dist\RemoteDesktop-1.0.0-win-x64` and `dist\RemoteDesktop-1.0.0-win-x64.zip` (`21.03 MB`, `73` SHA-256 checksum entries). Launched packaged `Signalling.exe` (`/health` returned `healthy`), `RemoteDesktop.Host.exe`, and `RemoteDesktop.Controller.exe`, clicking through all 10 sidebar tabs cleanly via Windows UI Automation.
- **WpfUiRenderingAndNavigationTests:** Verifies on STA threads that both `Host.MainWindow` and `Controller.MainWindow` render `#0B0F19` dark backgrounds, show **exactly one page** at a time across all 5 sidebar tabs, keep controls accessible at minimum and maximized window sizes, and show the disconnected placeholder on `Controller`.

---

## Known Limitations & Unverified Scope

- **Cross-Network Multi-Laptop Testing Not Performed:** Local loopback (`127.0.0.1`) WebRTC streaming and UDP STUN probes were verified locally, **not** across two separate internet networks or a live TURN relay (`coturn`).
- **Interactive Desktop Capture:** In the non-interactive automation shell, `BitBlt` returned `Win32 error 5` (`ERROR_ACCESS_DENIED`), confirming OS lock-screen boundary respect; live desktop pixel capture and multi-laptop screen streaming must be verified interactively in an unlocked Windows session.
- **No Unattended Access or OS Input Injection:** Intentionally omitted by design in v1.0.0. See [Documentation/FINAL_REPORT.md](FINAL_REPORT.md) for complete release details.
