# Canary

Bait files that catch ransomware early.

[![Latest release](https://img.shields.io/github/v/release/MrAurevo/Canary?style=flat-square&label=&color=e53935)](https://github.com/MrAurevo/Canary/releases/latest)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue?style=flat-square)](LICENSE)
![Platform: Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-informational?style=flat-square)

![Canary, Status tab in English](docs/screenshots/status.jpg)

Local Windows app by Mr-Aurevo: free, no account, no telemetry.
The only network call is an optional read-only check of the latest GitHub release (can be turned off in About).

## What it does

Ransomware encrypts every file it can reach, as fast as it can. Canary places a few bait files
("canaries") in the folders you choose: a fake password list, a fake accounts spreadsheet, a fake
lease contract. You have no reason to open them; ransomware does not know that.

As soon as a bait file is changed, renamed or deleted, Canary:

- shows an alert in the corner of the screen, with the likely suspect: the program that was writing
  the most at that moment. It is a guess, not proof, so the alert also names the other programs that
  were writing;
- offers two buttons: **Block** (stops that program and puts the bait files back) or **Pass**
  (puts the bait files back without stopping anything). The changed file is kept next to the bait
  file, under another name;
- writes the event to its local journal.

Canary also checks the bait files at startup and every 10 minutes, so a change made while it was
closed is still reported.

It lives in the notification area, needs no administrator rights and starts with Windows (can be
turned off). By default it watches Documents, Desktop, Pictures and Downloads. The names of the bait
files differ from one PC to another, so that ransomware cannot skip a known list. When only
OneDrive, Dropbox or Google Drive was writing, a change limited to the metadata of a bait document is
accepted silently; anything else raises the alert. Uninstalling removes the bait files, except any
you edited yourself.

Canary does not replace an antivirus or a backup: it warns you early, to limit the damage.

## Download

Installer: [Releases](https://github.com/MrAurevo/Canary/releases/latest) (`Canary_<version>_x64-setup.exe`). It installs for the
current user, without administrator rights. To update, run the newer installer.

> [!NOTE]
> **SmartScreen or antivirus warning?** The app is not code-signed, so Windows SmartScreen may warn about an unknown publisher, and an antivirus may flag it by mistake (false positive). Check that the file comes from the [releases](https://github.com/MrAurevo/Canary/releases) and that its SHA-256 matches the one published there, then choose "More info" › "Run anyway". If it does not match, do not run it. Never turn off your antivirus for it: when in doubt, build it from source.

Requirements: Windows 10 or 11, 64-bit.

## Build

`Build.cmd` (needs Node.js and the Rust toolchain). Tests: `cargo test --manifest-path src-tauri/Cargo.toml` and `npm test`.

## Security and contributions

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md). Bugs and ideas are welcome as issues;
pull requests are not accepted (see [CONTRIBUTING.md](CONTRIBUTING.md)). Privacy: [PRIVACY.md](PRIVACY.md).

## Disclaimer

> [!IMPORTANT]
> **Provided as is, without warranty of any kind.** You use it at your own risk. To the extent permitted by law, the author is not liable for any damage or loss of data.
>
> **The only official downloads are the [releases of this repository](https://github.com/MrAurevo/Canary/releases).** The author is not responsible for copies, modified versions or downloads offered anywhere else.

## License

Copyright (C) 2026 Mr-Aurevo-X

Free software under the GNU General Public License, version 3 or (at your option) any later
version: see [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party components keep their own licenses:
see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The names and icons are covered by
[TRADEMARK.md](TRADEMARK.md).
