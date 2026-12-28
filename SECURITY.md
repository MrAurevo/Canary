# Security policy — Canary

## Scope

Canary is a local Windows desktop app (Tauri v2 (Rust) + WebView2). It runs with normal user rights.
There is no Mr-Aurevo-X server, no account and no telemetry.

Outbound network, only when it happens:

- an **optional** read-only check of the latest GitHub release (turn it off in About);
- support links (Discord) and the crypto tips window, only when you click them;
- actions you start yourself in the app.

Official builds: only the Releases of <https://github.com/MrAurevo/Canary>. Modified copies distributed by
others are not covered.

## Reporting

Please report security problems **privately** with a GitHub Security Advisory:
<https://github.com/MrAurevo/Canary/security/advisories/new>

Do not open a public issue with exploit details. This is a one-person project: expect a first answer
within a few weeks.

## Hardening

- Release and support links are checked against a fixed list of hosts; the app never downloads or
  installs anything.
- The donation window copies addresses only from the list built into the app.
- Canary never runs itself as administrator. "Stop as administrator" starts `taskkill.exe` from the
  Windows system folder, after checking that the process is still the one that was seen writing.
- The interface is loaded from the app itself, with a Content Security Policy that blocks remote scripts.
