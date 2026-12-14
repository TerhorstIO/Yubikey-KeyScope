# Yubikey-KeyScope

Windows-Anwendung zum Auslesen von YubiKeys und zum Import von OATH-Konten aus KeePass und Bitwarden.

## Schnellstart

1. [Aktuelles Release](https://github.com/TerhorstIO/Yubikey-KeyScope/releases/latest) als ZIP herunterladen und vollständig entpacken.
2. YubiKey Manager CLI installieren.
3. Optional für Bitwarden das mitgelieferte Skript `install-bw.ps1` ausführen. Im Quellcode liegt es unter `scripts/`.
4. YubiKey anschließen und `KeyScope.exe` starten.

## Geräteübersicht

Windows x64, .NET Framework 4.8, getestet mit ykman 6.0.0-beta.1 aus dem Yubico-Installationsordner. Alternativ wird ykman.exe im PATH gesucht.

KeyScope.exe und PinHost.exe zusammen im selben Ordner lassen. KeyScope.exe starten. Nach einem Gerätewechsel „Neu einlesen“ wählen. Bis dahin bleiben die letzten Ergebnisse im Fenster sichtbar. Unter „Retired“ stehen alle 20 PIV-Slots. Key / Zert. zeigt getrennt, ob Schlüsselmetadaten und Zertifikat lesbar sind. Ein Pfeil nach unten markiert abgelaufene Zertifikate. Die Laufzeitprüfung bestätigt weder Vertrauen noch Sperrstatus oder Übereinstimmung mit dem Schlüssel.

Beim Einlesen fragt die App nach der PIV-PIN für geschützte Datenobjekte sowie bei Bedarf separat nach FIDO2-PIN und OATH-Passwort. Überspringen setzt den Scan ohne den jeweiligen Zugang fort. „Geschützt abrufen“ erlaubt eine erneute Abfrage. Die App hält Eingaben nur für den jeweiligen Teil des Scans im Speicher und übergibt sie über eine anonyme Pipe an PinHost. Keine Übergabe als Kommandozeilenargument oder Speicherung in Dateien. Bereits gelesene Daten bleiben bis zum nächsten Scan oder Schließen sichtbar. Falsche PINs können den Zugang sperren. Bei Zugriffsfehlern für FIDO unter Windows ggf. als Administrator starten. Nur auffindbare Passkeys sind auflistbar. Fingerabdrücke werden als Verzeichniseinträge angezeigt, sofern unterstützt.

OATH zeigt Konten inklusive versteckter Einträge, Typ und Zeitraum. OTP zeigt die Konfiguration der beiden Slots im Umfang von otp info. Keine Codeberechnung, keine Ausgabe privater Schlüssel, Passwörter oder OTP-Seeds. PIV-Objekte mit bekannter ID lassen sich als Hexdaten abfragen, soweit ohne PIN lesbar. Keine automatische Speicherung der Ergebnisse. Fenster vor Weitergabe des PCs schließen.

Build in PowerShell mit `.\build.ps1`. Die Programme landen unter `bin/`. Lesetest mit .\bin\KeyScope.exe --test | Out-String bei genau einem angeschlossenen Gerät.


## OTP-Import

„OTP importieren“ wird nach dem Scan für Geräte mit Seriennummer aktiv. Der Import schreibt in OATH. Die zwei programmierbaren Yubico-OTP-Slots bleiben unverändert.

### KeePass-XML

Einen KeePass-2-XML-Export lokal auswählen. Er kann sämtliche Kennwörter im Klartext enthalten. Außerhalb synchronisierter Ordner ablegen und nach der Migration sicher entfernen. Unterstützt werden TimeOtp- und HmacOtp-Felder, otp mit otpauth-URI sowie TOTP Seed und TOTP Settings. Verlauf und gekennzeichneter Papierkorb werden ausgelassen. Kein direkter KDBX-Import.

### Bitwarden

Die offizielle CLI 2026.11.2 wird über install-bw.ps1 unter %LOCALAPPDATA%\KeyScope installiert und per SHA-256 geprüft. In der GUI Server auswählen oder die eigene HTTPS-Basisadresse angeben. E-Mail und Master-Passwort sowie bei Bedarf einen bereits verfügbaren Authenticator- oder E-Mail-Code eintragen. SSO, WebAuthn, CAPTCHA und interaktive Gerätefreigaben sind im Dialog nicht implementiert.

Für jeden Abruf wird ein neues CLI-Profil angelegt. Das Passwort geht als Umgebungsvariable an den Login-Prozess. Die E-Mail und ggf. der kurzlebige 2FA-Code stehen in den Prozessargumenten. Die CLI liefert vollständige aktive Tresoreinträge an den lokalen Prozess. Die Vorschau verwendet die OTP-Felder, Kontonamen und Benutzernamen. Keine Speicherung eines Klartext-Tresorexports. Die App versucht vor der Vorschau die Abmeldung und entfernt das Profil. Nach einem Absturz können temporäre Sitzungsordner unter %LOCALAPPDATA%\KeyScope verbleiben. Steam, archivierte oder gelöschte Einträge und gesperrte Organisationszugänge werden nicht importiert.

### Prüfen und schreiben

Alle neuen unterstützten Konten sind vorausgewählt. Gleichnamige Einträge werden nach OATH-ID übersprungen. Identische Secrets unter anderen Namen können nicht mit dem Bestand abgeglichen werden. Bei Bedarf Touch für alle gewählten Einträge aktivieren. Vor dem Bestätigen Zielgerät und Auswahl prüfen. Keine parallelen Änderungen in anderen Programmen vornehmen. Der Import übergibt je Konto ein PSKC-Dokument über die Standardeingabe an ykman. Nach jedem Import wird der Kontoname auf dem Gerät geprüft. Bei vollem Speicher oder Fehler stoppt der Vorgang, bereits übertragene Konten bleiben erhalten. Vor Entfernen der Quelle die TOTP-Codes vergleichen. Bei HOTP verändert jede Codeerzeugung den Zähler.

Tests mit .\test.ps1 verwenden synthetische Daten und simulierte Schreibziele. Es erfolgt kein Zugriff auf einen echten Tresor und kein Schreiben auf Hardware.
