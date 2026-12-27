# Changelog

## 0.1.1

First public version.

- Canary places a few bait files in Documents, Desktop, Pictures and Downloads, and warns you as soon as one is changed, renamed or deleted: the sign of ransomware at work.
- The alert names the suspect program and offers Block or Pass.
- French and English interface, no administrator rights, no account, no telemetry.
- New app icon; the notification-area icon turns into a solid red bird during an alert.
- The title bar shows the app name and version.

Canary does not replace an antivirus or a backup.

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.

## 0.1.0

First version.

- Bait files (TXT, DOCX, XLSX) in Documents, Desktop, Pictures and Downloads, named in the Windows language (French or English).
- Real-time watch: a change, rename or delete of a bait file opens an alert with the suspect program and Block / Pass.
- Integrity check at startup and every 10 minutes.
- Sync tools (OneDrive, Dropbox, Google Drive) are told apart from attacks.
- Notification-area icon (turns red on alert), pause for 1 hour, start with Windows.
- Journal of events; French and English interface.
- Uninstall removes the bait files Canary placed (never a file you edited).

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.
