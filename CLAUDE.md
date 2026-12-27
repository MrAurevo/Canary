# Canary — mémo pour Claude

App Tauri v2 (installeur NSIS) du Dev Central Tree, générée par `new-app` (DevTreeTemplates).
Peut devenir public sur GitHub (décision de Mr-Aurevo, 2026-12-27, qui remplace celle du 2026-12-20). Push et release : son accord à chaque fois. Ce fichier n'est pas suivi par git.

## Ce qui suit est fixé

- **Version** : 6 fichiers à garder alignés — `VERSION`, `package.json`, `package-lock.json`,
  `src-tauri/tauri.conf.json`, `src-tauri/Cargo.toml`, `src-tauri/Cargo.lock`. Les mettre à jour ensemble à la main
  (pas de release Shipyard ; `Shipyard/apps/Canary.toml` reste, Fleet et la synchro légale y lisent la liste des apps).
- **identifier** de `tauri.conf.json` (`be.mraurevo.canary`) : permanent, ne jamais le changer
  (il fixe le dossier de données et la clé de désinstallation).
- **Copies vendorées, ne pas éditer ici** (éditer la source dans `02_Shared_Infrastructure`) :
  `ui/vendor/pc-command-kit/` (UI-proprietaire, mis à jour par Fleet, recette `ui-kit`) ; par `scripts\Sync-All.ps1` : `ui/legal/`, `ui/support-*.js|css`, `LICENSE`, `TERMS.md`,
  `PRIVACY.md`, `TRADEMARK.md`, `CONTRIBUTING.md`, `LICENSE.fr.md` (LegalHelpers),
  `src-tauri/crypto_donations.json` (HostHelpers). Ajouts propres à l'app : `legal-extra/<fichier>.md`.
- **Contrat UI « ruleshub »** (`docs/ruleshub/` à la racine du tree) : FR | EN, dons au-dessus d'À propos,
  vérif GitHub Latest optionnelle sans téléchargement, chemins locaux dans À propos, Accueil propre à l'app.
- L'UI parle au backend via `ui/tauri-bridge.js` (contrat `window.pywebview.api`) : toute nouvelle commande
  Rust de `src-tauri/src/lib.rs` doit y être ajoutée.
- Pas de signature de code. Ne pas appeler `tauri build` à la main pour un installeur distribué : `Build.cmd`.

## Commandes

| Action | Commande |
|---|---|
| Lancer en dev | `npm run desktop` (ou `Lancer.cmd`) |
| Tests Rust | `cargo test --manifest-path src-tauri/Cargo.toml` |
| Installeur | `Build.cmd` → `src-tauri\target\release\bundle\nsis\Canary_<version>_x64-setup.exe` |
