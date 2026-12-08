# Changelog

Neueste Version oben. Die Release-Notes je Version stehen auf der GitHub-Release-Seite. Die ausführliche Analyse
der Abstürze 1.4.0–1.4.8 enthält Kontodaten und wird nicht mit diesem Repository verteilt.

## 1.4.12 — 2026-12-08

Sauberer Start auf einem frischen PC, kein leeres Fenster, und der Client-Cache nur auf Bestätigung.

- **Das CA-Zertifikat wird vor der Zertifikatsprüfung installiert** (`system::ensure_ca` in `start()`, vor
  `ca::preflight`). Bisher prüfte der TLS-Handshake gegen einen Store, in dem das Zertifikat auf einem frischen PC
  noch nicht lag — der Start scheiterte, bevor er das Spiel erreichte.
- **Ein bald ablaufendes Zertifikat blockiert den Start nicht mehr.** `preflight` gibt die Resttage zurück,
  `expiry_is_warning` (< 30 Tage) macht daraus einen Hinweis im Schritt-Feld; der Client akzeptiert das Zertifikat
  weiterhin.
- **Ein Start, der den nativen Zustand nicht lesen kann, zeigt die Login-Ansicht** mit Grund und „Erneut versuchen“
  statt eines leeren Fensters. Neu: `app/ui/tests/startup.test.cjs` (`node --test`) prüft Startfehler, Retry,
  angemeldet/abgemeldet und den Cache-Flow ohne Browser.
- **Client-Cache: Angebot, keine Automatik.** Ist `<Client-Ordner>/Cache` vorhanden (der Ordner mit `WTF` und
  `Interface`, also `_forever_`), zeigt der Launcher eine Leiste mit der Dateizahl; gelöscht wird erst nach
  `dialog.confirm`, und nur einmal pro Client-Ordner (Merkdatei `cache-cleared.json` mit `game_dir` und
  Zeitstempel). „Später“ schreibt nichts. Gelöscht wird ausschließlich dieser `Cache` (kein Symlink, kein `WTF`,
  kein `Interface`); Fehler landen als `cache: not cleared` im Log und brechen keinen Start ab.

## 1.4.11 — 2026-12-06

Nicht schreibbare Stores sind im Report als „gefunden, nicht geschrieben“ sichtbar.

- **`unwritable`-Stores stehen zusätzlich in `report.failed`.** In 1.4.8 führte sie keine der beiden Listen, sodass
  `Ready` für einen Client stehen konnte, der Blizzards Schlüssel behielt. `complete()` bleibt `false`, und der
  `patch_now`-Warnpfad nennt Adresse und Grund.
- **Kein Retry für einen Store, der nie geschrieben werden kann:** `next_step` fragt nur die verbleibenden
  `failed`-Einträge, und der Watcher schreibt dafür keine „write refused“-Zeile.
- **`strict` bricht weiterhin ab**, wenn nur nicht schreibbare Stores gefunden wurden (Fenster 60 s). Belegt in
  `a_read_only_page_is_reported_but_not_written` und `a_shared_mapping_of_a_file_is_read_but_not_written`.

## 1.4.10 — 2026-12-06

Key-Patcher: die Suche liest nur noch den neuen Teil einer gewachsenen Region.

- **Unveränderte Regionen werden nicht erneut gelesen.** `login_scan` merkt sich je Region die bereits gescannte
  Obergrenze und liest nur `[gesehen, hi)`. Während der Wartezeit auf den Schlüsselspeicher kostete jede gewachsene
  Heap-Region vorher bei jedem 50-ms-Pass die ganze Region, dazu kam jede Sekunde ein Vollscan über alle Regionen
  ohne Datei (im Log: eine 120-MB-`[mapped]`-Section).
- **Ein Store, der im bereits gelesenen Teil einer gewachsenen Region entsteht**, wird jetzt beim nächsten
  Sekundentakt gefunden (bis zu 1 s statt bis zu 50 ms); ein Store in einem neuen oder gewachsenen Teil weiterhin
  beim nächsten Pass.
- Unverändert: `[mapped]`-Sections ohne Datei dahinter werden nur gemeldet, nicht geschrieben
  (`shared_policy=report_only`).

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
