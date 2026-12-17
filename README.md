# Vaira

Kleine macOS-App für 2FA-Codes (TOTP) in der Menüleiste, geschrieben in Swift.

## Funktionen

- Codes mit Restzeit-Ring und Suche, Klick kopiert den Code
- ⌘V übernimmt `otpauth://`-Links oder einen reinen Schlüssel
- JSON-Import mit Vorschau, doppelte Schlüssel werden übersprungen
- JSON-Export als Sicherung
- 6 bis 8 Stellen, SHA-1/256/512, Intervall frei wählbar

## Installation

Voraussetzungen: Apple Silicon, macOS 14 oder neuer, Xcode Command Line Tools (`xcode-select --install`).

```
/bin/zsh build.sh
```

Das Skript führt einen Selbsttest aus, baut die App, ersetzt `/Applications/Vaira.app` und startet sie. Nach einem Neubau fragt macOS eventuell nach dem Passwort für den Schlüsselbund.

## Import-Formate

- MinaOTP: Liste mit `remark`, `secret` und `issuer`
- 2FAS, Aegis und Bitwarden, jeweils unverschlüsselt exportiert
- Listen mit `otpauth://totp/`-Links

HOTP und Steam werden nicht unterstützt.

## Sicherheit

- Die Schlüssel liegen nur im macOS-Schlüsselbund. Die App greift nicht auf das Netzwerk zu.
- Export-Dateien sind unverschlüsselt. `*.json` ist darum in `.gitignore` ausgeschlossen.
