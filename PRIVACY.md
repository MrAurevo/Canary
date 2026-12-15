# Privacy — Canary

Publisher: Mr-Aurevo-X · Product: Canary

## Summary

Canary has no account, no analytics, no telemetry and no crash reporting. Mr-Aurevo-X runs
no server and receives nothing from the app. What it keeps stays on your PC.

## 1. Network

| When | Request | Who receives it | What is sent |
|---|---|---|---|
| A moment after start-up, **only if** "Check for new versions on GitHub" is on in **About** | `GET https://api.github.com/repos/Mr-Aurevo-X/Canary/releases/latest` | GitHub (Microsoft) | Your IP address and the usual headers of the browser engine (user agent, language). Nothing is downloaded. |

Turn the check off in **About**: the app then makes no network request on its own for updates.

Links you click open in your default browser and are then governed by those sites' own policies:

- **Open on GitHub** (update notice): the release page on `github.com`;
- **Discord**: `discord.com`;
- **Crypto tips**: nothing is opened; the address you choose is copied to the clipboard.

## 2. What is stored on this PC

| What | Where |
|---|---|
| Language and update-check choice (shared with other Mr-Aurevo-X apps) | `%LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json` |
| Files you export | The file or folder you choose |

## 3. How to erase everything

1. Uninstall Canary from Windows Settings › Apps.
2. Delete `%LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json` only if no other Mr-Aurevo-X app still
   uses it.

## 4. Contact

<https://github.com/Mr-Aurevo-X/Canary/issues> (public) or, for security problems,
[SECURITY.md](SECURITY.md) (private).
