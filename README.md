# Win11-Datenschutz

Setzt unter Windows 11 datenschutzfreundliche (DSGVO-orientierte) Einstellungen – per GUI oder Kommandozeile.

## Start
1. Repository als ZIP herunterladen (Code → Download ZIP) und entpacken, z. B. nach `C:\Win11-Datenschutz`.
2. **Start.bat** doppelklicken → Administratorabfrage bestätigen.
3. Einstellungen anhaken (empfohlene sind vorausgewählt) → **Ausgewählte anwenden** → Windows neu starten.

## Sicherheit / Rückgängig
- Vor jeder Änderung wird der alte Zustand als `Backup_<Datum>.json` in `C:\ProgramData\Win11-Datenschutz` gespeichert.
- Zusätzlich wird (falls der Computerschutz aktiv ist) ein Systemwiederherstellungspunkt angelegt.
- **Sicherung wiederherstellen…** spielt eine Sicherung zurück. Protokoll: `log.txt` im selben Ordner.

## BSI-Sicherheitswarnungen
Der Reiter **BSI-Warnungen** zeigt die aktuellen Sicherheitswarnungen des BSI-Warn- und Informationsdienstes (WID, wid.cert-bund.de):
- Standardmäßig nur Warnungen, die für Windows-PCs relevant sind (Windows, Edge, Office, Chrome, Firefox, Adobe, Java, 7-Zip …), ab Schweregrad „mittel“. Mit **Filter bearbeiten** lässt sich die Liste um eigene Programme ergänzen.
- Klick zeigt die Beschreibung, Doppelklick öffnet die Warnung im BSI-Portal.
- Mit **Täglich automatisch prüfen und melden** wird eine geplante Aufgabe angelegt (täglich 9:00 Uhr und 5 Minuten nach der Anmeldung). Bei neuen relevanten Warnungen mit Schweregrad „hoch“ oder „kritisch“ erscheint eine Windows-Benachrichtigung; ein Klick darauf öffnet das Programm.
- Da der BSI-Feed nur die Meldungen der letzten 1–2 Tage enthält, sammelt das Programm sie lokal (60 Tage) in `%LOCALAPPDATA%\Win11-Datenschutz`.

## Kommandozeile
```
Start.bat -List                       # alle Einstellungen mit Id
Start.bat -Status                     # aktueller Zustand
Start.bat -Apply                      # empfohlene Einstellungen
Start.bat -Apply -Preset All          # inkl. optionaler
Start.bat -Apply -Only ad_id,se_web   # nur bestimmte
Start.bat -Restore latest             # letzte Sicherung zurück
Start.bat -BsiUpdate                  # BSI-Warnungen abrufen
```

## Was gesetzt wird
Telemetrie & Diagnose (Diagnosedaten-Minimum, DiagTrack-Dienst, Telemetrie-Aufgaben, Feedback, Fehlerberichte, CEIP),
Werbe-ID, Tipps/Vorschläge/automatische App-Installationen, Sperrbildschirm- und Startmenü-Werbung,
Online-Spracherkennung, Freihand-/Eingabepersonalisierung, Aktivitätsverlauf, Cloud-Zwischenablage,
P2P-Updates, Bing-Websuche, Suchhighlights, Copilot, Recall, Widgets, App-Zugriff auf persönliche Daten
und Edge-Telemetrie. **Optional** (nicht vorausgewählt, schränken Funktionen ein): Einstellungs-Sync,
„Mein Gerät suchen“, Standort, Kamera/Mikrofon, Dateizugriff von Apps.

## Lizenz
MIT – siehe [LICENSE](LICENSE). Nutzung auf eigene Verantwortung; vorher Snapshot oder Wiederherstellungspunkt anlegen.

## Hinweise
- HKCU-Einstellungen gelten für das Konto, das das Programm ausführt. Als Standardbenutzer mit fremdem Admin-Konto gestartet, landen sie beim Admin – das Programm warnt dann.
- Windows Home/Pro senden mindestens „erforderliche“ Diagnosedaten; komplett aus geht nur bei Enterprise/Education.
- Edge zeigt nach dem Setzen der Richtlinien „Von Ihrer Organisation verwaltet“ – das ist normal.
- Das Tool reduziert die Datenübermittlung deutlich, macht Windows aber nicht automatisch „DSGVO-konform“ (das hängt vom Einsatzzweck, Verträgen und Dokumentation ab).
