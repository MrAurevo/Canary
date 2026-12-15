Privacy — Canary
Publisher: Mr-Aurevo-X · Product: Canary

No account, no analytics, no telemetry, no crash reporting, no Mr-Aurevo-X server. Mr-Aurevo-X receives nothing from the app. What it keeps stays on your PC.

1. Network
Only if "Check for new versions on GitHub" is on (About): a moment after start-up, GET https://api.github.com/repos/Mr-Aurevo-X/Canary/releases/latest. GitHub (Microsoft) receives your IP address and the usual browser engine headers (user agent, language). Nothing is downloaded.
Links you click (GitHub, Discord) open in your browser, under those sites' policies. Crypto tips open nothing: the address you choose is copied to the clipboard.

2. Stored on your PC
- Language and update-check choice (shared by Mr-Aurevo-X apps): %LOCALAPPDATA%\Mr-Aurevo-X\user-settings.json
- Files you export: where you save them.

3. Delete everything
Uninstall the app, then delete user-settings.json if you no longer use other Mr-Aurevo-X apps.

4. Contact
https://github.com/Mr-Aurevo-X/Canary/issues (public); security problems: SECURITY.md (private).
