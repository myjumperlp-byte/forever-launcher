# Changelog

Neueste Version oben. Die Release-Notes je Version stehen auf der GitHub-Release-Seite. Die ausführliche Analyse
der Abstürze 1.4.0–1.4.8 enthält Kontodaten und wird nicht mit diesem Repository verteilt.

## 1.4.9 — 2026-12-06

P0-Fixes am Key-Patcher (Bericht §11.4):

- **Jede Logzeile ist zuordenbar.** `launcher.log`, `session.log` und `keypatch.log` tragen Datum und Uhrzeit
  in UTC, Launcher-Version, Client-Build, PID und eine Session-ID. Die Zeilen eines Starts lassen sich damit
  ohne Raten zusammenführen.
- **`ready` heißt vollständig gepatcht.** Jeder gefundene Store muss geschrieben und zurückgelesen sein. Ein
  Store, den das Mapping nicht schreiben lässt, steht als `stores_unwritable` im Report, und die Sitzung
  meldet „teilweise“ statt eines Erfolgs, den es nicht gibt.
- **`strict` bricht auch bei ausschließlich nicht schreibbaren Stores ab** (bisher nur, wenn gar kein Store
  gefunden wurde).
- **`[mapped]`-Sections ohne Datei dahinter werden nur gemeldet, nicht geschrieben**
  (`shared_policy=report_only` im `session.log`); Mappings einer Datei bleiben unverändert.
- **Der Client wird nur noch um Write und Read-back angehalten.** Ein Store wird 3× mit 100 ms Abstand in
  einem 2-s-Budget beschrieben statt bis zu 6 s suspendiert — ausgelegt auf die 6000 ms, die der Server
  tatsächlich wartet (`Network.EnterEncryptedModeDelay` aus `zzz-local.conf`).
- **Kein Dauer-Vollscan mehr, sobald Stores gepatcht sind:** 32-Byte-Beobachtung alle 250 ms statt des
  gesamten Prozessgedächtnisses jede Sekunde.
- **Diagnose:** `FOREVER_DUMP_STORES=1` schreibt einen Store-Rebuild samt Image-Kopie nach `store-dump.log`
  (Experiment 1; standardmäßig aus).
- **Der Windows-Download ist der NSIS-Installer**, nicht mehr die nackte `.exe`: installierbar,
  deinstallierbar, mit Startmenü-Eintrag.
