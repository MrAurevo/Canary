# Changelog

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
