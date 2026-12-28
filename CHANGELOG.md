# Changelog

## 0.1.2

Security and reliability fixes.

- A program that only calls itself OneDrive, Dropbox, Google Drive, Explorer or a part of Windows is no longer trusted: Canary checks its signature or its location, and can stop it.
- An encrypted or deleted bait file always raises the alert, even when only a sync tool was writing.
- If Canary's list of bait files is lost or damaged, it is rebuilt and changes made meanwhile are reported.
- The Status tab no longer says "Watching" when bait files are missing or changed, or when a folder is not covered.
- A bait file you edited is never lost: it is kept under another name, or left in place when you remove the bait.
- Bait file names now differ from one PC to another. Existing bait files are renamed at the first start, unless they were changed.
- "Stop as administrator" now runs the Windows taskkill tool instead of Canary itself, and tells whether the program really stopped.
- The alert says that the suspect is a guess and names up to three other programs that were writing, each once. Canary's own window is no longer among them.

Windows builds are not code-signed; SmartScreen may warn. Each asset is listed with its SHA-256 in `SHA256SUMS.txt`.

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
